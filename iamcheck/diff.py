"""실패→통과 재검증.

직전 실행 문서와 이번 점검 결과를 비교해, 직전에 있던 발견 사항(finding)이 이번에 사라진 경우를 기록한다.
사라진 발견 사항마다 레지스트리의 remediation_events (예: EnableMFADevice, DeleteAccessKey) 를
직전 실행 시각 ~ 이번 실행 시각 사이에 CloudTrail(us-east-1) 에서 찾아 대상 이름이 맞는 이벤트를 붙인다.

- verification = "cloudtrail_matched": 조치 이벤트 eventID 가 붙음 (AWS 기록으로 뒷받침)
- verification = "unexplained": 붙일 이벤트가 없음 (시간 경과로 기준을 벗어남, 조회 상한, 다른 경로의 조치 등)
  → reviewer_note 를 비워 두고 주간 검토에서 사람이 적는다
"""
import json
from datetime import datetime, timezone

from . import registry
from .checks import parse_ts
from .collector import iso


def _targets(finding):
    """발견 사항에서 이벤트와 맞춰 볼 대상 이름."""
    names = set()
    key = finding.get("key", "")
    parts = key.split(":")
    if len(parts) >= 2 and parts[0] in ("user", "role", "key"):
        names.add(parts[1])
    data = finding.get("data") or {}
    for k in ("user", "role"):
        if data.get(k):
            names.add(data[k])
    res = finding.get("resource") or ""
    if res.startswith("arn:") and "/" in res:
        names.add(res.rsplit("/", 1)[-1])
    return {n for n in names if n and n != "<root_account>"}


def _event_matches(ev, finding):
    if (finding.get("key") or "").startswith("root:"):
        return ev.get("user_identity_type") == "Root"
    targets = _targets(finding)
    if not targets:
        return False
    hay = json.dumps({"p": ev.get("request_parameters"), "r": ev.get("resources")}, default=str)
    return any('"%s"' % t in hay or "/%s\"" % t in hay for t in targets)


def compute(prev_doc, current_checks, collector, config, now):
    if not prev_doc:
        return {"previous_run": None, "transitions": [], "regressions": [], "limits": []}
    prev_time = parse_ts((prev_doc.get("run") or {}).get("started_at"))
    prev_checks = {c["check_id"]: c for c in prev_doc.get("checks", [])}
    transitions, regressions, limits = [], [], []
    lookups_left = config.max_remediation_lookups
    event_cache = {}

    def events_for(name):
        nonlocal lookups_left
        if name in event_cache:
            return event_cache[name]
        if lookups_left <= 0:
            limits.append("재검증 이벤트 조회 상한(%d) 도달: %s 조회 안 함" % (config.max_remediation_lookups, name))
            event_cache[name] = None
            return None
        lookups_left -= 1
        evs, src, truncated = collector.lookup_events(config.iam_event_region, event_name=name, start=prev_time,
                                                      end=now, max_pages=config.max_lookup_pages)
        if truncated:
            limits.append("%s 이벤트 일부만 조회" % name)
        event_cache[name] = (evs, [s["source_id"] for s in src])
        return event_cache[name]

    for cid, cur in current_checks.items():
        prev = prev_checks.get(cid)
        if not prev:
            continue
        if prev.get("status") == "PASS" and cur.get("status") == "FAIL":
            regressions.append({"check_id": cid, "title": registry.CHECKS[cid]["title"]})
        if prev.get("status") != "FAIL" or cur.get("status") not in ("PASS", "FAIL"):
            continue
        cur_keys = {f["key"] for f in cur.get("findings", [])}
        for f in prev.get("findings", []):
            if f["key"] in cur_keys:
                continue
            matched, sources = [], []
            for name in registry.CHECKS[cid]["remediation_events"]:
                got = events_for(name)
                if not got:
                    continue
                evs, srcs = got
                for ev in evs:
                    if _event_matches(ev, f):
                        matched.append({"event_id": ev["event_id"], "event_name": ev["event_name"],
                                        "event_time": iso(parse_ts(ev["event_time"])),
                                        "actor": ev.get("user_arn") or ev.get("username")})
                        sources += srcs
            transitions.append({
                "check_id": cid,
                "finding_key": f["key"],
                "resource": f.get("resource"),
                "previous_message": f.get("message"),
                "previous_run_key": (prev_doc.get("storage") or {}).get("key"),
                "check_status_change": "%s→%s" % (prev.get("status"), cur.get("status")),
                "window": {"start": iso(prev_time), "end": iso(now)},
                "evidence_events": matched,
                "sources": sorted(set(sources)),
                "verification": "cloudtrail_matched" if matched else "unexplained",
                "reviewer_note": None,
                "provenance": "tool_derived",
                "trust": "B" if matched else "C",
            })
    return {
        "previous_run": {
            "key": (prev_doc.get("storage") or {}).get("key"),
            "content_sha256": (prev_doc.get("integrity") or {}).get("content_sha256"),
            "started_at": iso(prev_time),
        },
        "transitions": transitions,
        "regressions": regressions,
        "limits": limits,
    }
