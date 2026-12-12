"""점검 실행 → 증적 JSON 문서 조립.

문서 구조 (schema_version 2.0)
- tool / run / account / config : 누가·언제·어디서·어떤 기준으로
- trust_levels                  : 신뢰 수준 범례
- controls                      : ISMS-P 통제별 판정 묶음 (통제 → 점검)
- checks                        : 점검별 판정, 발견 사항, 근거 source_id·eventID, 재확인 방법
- sources                       : AWS 원본 응답 전체 (RequestId, 호출 시각, 응답 SHA-256)
- remediation                   : 직전 실행 대비 실패→통과 기록
- review_status                 : 주간 검토 기록 상태
- chain / storage / integrity   : 직전 문서 해시, 저장 위치, 이 문서 해시
"""
import os
import traceback
import uuid
from datetime import datetime, timezone, timedelta

from . import __version__, registry
from . import diff as diffmod
from .checks import CheckContext, RUNNERS, parse_ts
from .collector import iso, sha256_hex
from .evidence import seal, document_hash

SCHEMA_VERSION = "2.0"

TRUST_LEVELS = {
    "A": "AWS 원천: AWS 가 돌려준 원본 응답·자격 증명 보고서·CloudTrail 이벤트. RequestId·eventID·GeneratedTime 으로 AWS 쪽 기록과 대조할 수 있다",
    "B": "AWS 기록으로 뒷받침된 도구 판단: 도구가 연결한 결과지만 근거 eventID 가 붙어 있어 CloudTrail 에서 독립적으로 대조할 수 있다",
    "C": "도구 판단: 원천에 판정 규칙을 적용한 결과. 규칙·기준값·근거 source_id 가 문서에 있어 누구나 다시 계산할 수 있다",
    "D": "사람 입력: 검토자의 의견·조치 기록. 작성자의 진술이며, 검토 대상 문서의 해시와 묶여 저장된다",
}

STATUS_LABEL = {"PASS": "양호", "FAIL": "미흡", "INFO": "증적 수집", "ERROR": "점검 불가"}


def control_verdict(statuses_by_grade):
    """통제 판정: 점검 결과를 묶는다. 자동 점검 범위 밖 항목은 manual_scope 로 따로 남긴다."""
    statuses = [s for _, s in statuses_by_grade]
    if any(g == "위험" and s == "FAIL" for g, s in statuses_by_grade):
        return "자동 점검 기준 미흡"
    if any(s == "FAIL" for s in statuses):
        return "권고 사항 있음"
    if any(s == "ERROR" for s in statuses):
        return "일부 점검 불가"
    if all(s == "INFO" for s in statuses):
        return "증적 수집 (판정 없음)"
    return "자동 점검 항목 충족"


def build_check_record(cid, result):
    meta = registry.CHECKS[cid]
    return {
        "check_id": cid,
        "title": meta["title"],
        "controls": meta["controls"],
        "basis": [{"control_id": c, "name": registry.CONTROLS[c]["name"],
                   "criterion_summary": registry.CONTROLS[c]["criterion"]} for c in meta["controls"]],
        "grade": meta["grade"],
        "immediate_alert": meta["immediate_alert"],
        "legacy_check": meta.get("legacy"),
        "status": result["status"],
        "status_label": STATUS_LABEL[result["status"]],
        "summary": result["summary"],
        "rule": meta["rule"],
        "thresholds": result.get("thresholds", {}),
        "findings": result.get("findings", []),
        "data": result.get("data", {}),
        "limits": result.get("limits", []),
        "evidence": {"source_ids": result.get("sources", []), "cloudtrail_event_ids": result.get("events", [])},
        "source_apis": meta["sources"],
        "reverify": meta["reverify"],
        "provenance": "tool_derived",
        "trust": "C",
    }


def run_scan(collector, config, store, now=None, trigger=None, lambda_context=None, sleep=None):
    now = now or datetime.now(timezone.utc)
    run_id = uuid.uuid4().hex[:12]
    ident = collector.caller_identity()
    account = (ident["response"] or {}).get("Account") or "unknown"

    prev_key = store.latest_run_before(account, now) if store else None
    prev_doc, prev_note = None, None
    if prev_key:
        try:
            prev_doc = store.get_json(prev_key)
            from .evidence import verify_document
            v = verify_document(prev_doc)
            prev_note = {"key": prev_key, "hash_verified": v["match"], "content_sha256": v["claimed"]}
            if not v["match"]:
                prev_doc = None   # 해시가 안 맞는 문서는 비교 기준으로 쓰지 않는다
        except Exception as e:  # pragma: no cover - 저장소 오류
            prev_note = {"key": prev_key, "error": str(e)}
    prev_time = (prev_doc or {}).get("run", {}).get("started_at")

    kwargs = {"now": now, "previous_run_time": prev_time}
    if sleep:
        kwargs["sleep"] = sleep
    ctx = CheckContext(collector, config, **kwargs)
    results = {}
    for cid in registry.CHECKS:
        try:
            results[cid] = RUNNERS[cid](ctx)
        except Exception as e:
            results[cid] = {"status": "ERROR", "summary": "점검 중 예외: %s" % type(e).__name__, "findings": [],
                            "sources": [], "events": [], "thresholds": {}, "data": {},
                            "limits": [traceback.format_exc(limit=3)[-800:]]}

    checks = {cid: build_check_record(cid, r) for cid, r in results.items()}
    remediation = diffmod.compute(prev_doc, checks, collector, config, now)
    checks["IAM-22"]["summary"] = "점검 실행 기록, 실패→통과 %d건 (CloudTrail 근거 있음 %d건)" % (
        len(remediation["transitions"]),
        len([t for t in remediation["transitions"] if t["verification"] == "cloudtrail_matched"]))
    checks["IAM-22"]["data"] = {"transitions": len(remediation["transitions"]),
                                "regressions": remediation["regressions"]}

    controls = []
    for ctl, meta in registry.CONTROLS.items():
        cids = registry.checks_for_control(ctl)
        verdict = control_verdict([(checks[c]["grade"], checks[c]["status"]) for c in cids])
        controls.append({
            "control_id": ctl,
            "name": meta["name"],
            "criterion_summary": meta["criterion"],
            "coverage": meta["coverage"],
            "verdict": verdict,
            "checks": [{"check_id": c, "status": checks[c]["status"], "grade": checks[c]["grade"]} for c in cids],
            "manual_scope": meta["manual_scope"],
            "provenance": "tool_derived",
            "trust": "C",
        })

    review = review_status(store, account, now, config) if store else None
    doc = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "aws_iam_vulncheck", "version": __version__, "registry_version": registry.REGISTRY_VERSION,
                 "registry_sha256": sha256_hex({"controls": registry.CONTROLS, "checks": registry.CHECKS})},
        "run": {
            "run_id": run_id,
            "started_at": iso(now),
            "finished_at": iso(collector.clock()),
            "trigger": trigger,
            "lambda_request_id": getattr(lambda_context, "aws_request_id", None),
            "function_arn": getattr(lambda_context, "invoked_function_arn", None),
            "function_version": os.environ.get("AWS_LAMBDA_FUNCTION_VERSION"),
        },
        "account": {"account_id": account, "collector_arn": (ident["response"] or {}).get("Arn"),
                    "identity_source_id": ident["source_id"]},
        "regions": {"home": config.home_region, "iam_events": config.iam_event_region,
                    "cloudtrail_lookup": config.lookup_regions(), "access_analyzer": config.access_analyzer_regions},
        "config": config.public_dict(),
        "trust_levels": TRUST_LEVELS,
        "summary": summarize(checks),
        "controls": controls,
        "checks": [checks[c] for c in registry.CHECKS],
        "remediation": remediation,
        "review_status": review,
        "sources": collector.sources,
        "chain": {"previous_run": prev_note},
        "storage": None,
    }
    if store:
        key = store.run_key(account, now, run_id)
        doc["storage"] = {"key": key, "bucket": store.bucket or None, "immutable": store.immutable,
                          "object_lock_mode": config.object_lock_mode if store.immutable else None,
                          "retention_days": config.object_lock_retention_days if store.immutable else None}
    seal(doc)
    stored = store.put_json(doc["storage"]["key"], doc, now) if store else None
    return doc, stored


def summarize(checks):
    s = {"total_checks": len(checks), "by_status": {}, "by_grade_fail": {}, "immediate_alerts": []}
    for c in checks.values():
        s["by_status"][c["status"]] = s["by_status"].get(c["status"], 0) + 1
        if c["status"] == "FAIL":
            s["by_grade_fail"][c["grade"]] = s["by_grade_fail"].get(c["grade"], 0) + 1
            if c["immediate_alert"]:
                s["immediate_alerts"].append(c["check_id"])
    return s


def review_status(store, account, now, config):
    key = store.latest_review(account)
    last = None
    if key:
        try:
            rec = store.get_json(key)
            last = parse_ts(rec.get("reviewed_at"))
        except Exception:
            last = None
    due_at = (last + timedelta(days=config.review_cadence_days)) if last else None
    return {
        "cadence_days": config.review_cadence_days,
        "last_review_key": key,
        "last_reviewed_at": iso(last),
        "next_due_at": iso(due_at),
        "overdue": (due_at is None) or (now > due_at),
    }
