"""주간(설정 주기) 사람 검토 기록.

검토 기록은 사람의 진술(신뢰 수준 D)이다. 신뢰를 높이는 장치는 두 가지다.
1. 검토 대상인 그 기간의 일일 실행 문서 키와 해시를 기록에 박는다. 검토 후 원본이 바뀌면 해시가 안 맞는다.
2. 기록 자체도 해시를 붙여 Object Lock 으로 저장한다.

Discord 는 알림과 입력 폼 역할만 한다. 기록의 원본은 이 문서다.
Discord 폼으로 들어온 기록에는 Discord 가 서명한 요청 원문과 서명이 함께 남아, 애플리케이션 공개 키로
"이 내용을 이 Discord 계정이 이 시각에 제출했다"를 나중에도 다시 검증할 수 있다 (iamcheck.discord 참고).
검토자 신원은 호출 경로가 보증하는 만큼만 믿을 수 있다. Lambda 를 IAM 인증으로 호출하면
CloudTrail(데이터 이벤트를 켠 경우)이나 호출 주체 ARN 으로 대조할 수 있고, 그 값을 invoked_by 에 남긴다.
"""
import uuid
from datetime import datetime, timedelta, timezone

from .checks import parse_ts
from .collector import iso
from .evidence import seal, verify_document


def build_bundle(store, account, period_end, cadence_days):
    """검토 기간 [period_end - cadence, period_end) 의 실행 문서와 해시, 사람 확인이 필요한 항목."""
    start = period_end - timedelta(days=cadence_days)
    runs, open_items = [], []
    for key in store.runs_between(account, start, period_end):
        try:
            doc = store.get_json(key)
        except Exception as e:  # pragma: no cover
            runs.append({"key": key, "error": str(e)})
            continue
        v = verify_document(doc)
        summary = doc.get("summary", {})
        runs.append({"key": key, "content_sha256": v["claimed"], "hash_verified": v["match"],
                     "started_at": (doc.get("run") or {}).get("started_at"),
                     "failed_checks": [c["check_id"] for c in doc.get("checks", []) if c.get("status") == "FAIL"],
                     "immediate_alerts": summary.get("immediate_alerts", [])})
        for t in (doc.get("remediation") or {}).get("transitions", []):
            if t.get("verification") == "unexplained":
                open_items.append({"run_key": key, "check_id": t["check_id"], "finding_key": t["finding_key"],
                                   "previous_message": t.get("previous_message")})
    return {"period": {"start": iso(start), "end": iso(period_end), "cadence_days": cadence_days},
            "runs": runs, "unexplained_transitions": open_items}


def create_record(store, account, reviewer, opinion, actions=None, transition_notes=None, period_end=None,
                  cadence_days=7, invoked_by=None, now=None, review_id=None, entered_review_time=None,
                  reviewer_identity=None, discord=None):
    """검토 기록을 만들어 저장한다.

    entered_review_time: 검토자가 직접 입력한 검토 일시 {"text", "timezone", "parsed"} (사람 진술).
    reviewer_identity: 누가 입력했는지에 대한 근거 (Discord 계정, 대응표 결과 등).
    discord: 서명된 Discord 요청 정보 (서명, 원문 해시, 사용자 ID 등). 공개 키로 다시 검증할 수 있다.
    review_id 를 주면 같은 요청이 두 번 와도 같은 키가 되어, 이미 있으면 새로 쓰지 않는다.
    """
    if not reviewer or not opinion:
        raise ValueError("reviewer 와 opinion 은 필수")
    now = now or datetime.now(timezone.utc)
    period_end = parse_ts(period_end) or now
    review_id = review_id or uuid.uuid4().hex[:12]
    key = store.review_key(account, period_end, review_id)
    if store.exists(key):
        existing = store.get_json(key)
        return existing, {"key": key, "duplicate": True, "immutable": store.immutable}
    bundle = build_bundle(store, account, period_end, cadence_days)
    notes = transition_notes or {}
    record = {
        "record_type": "periodic_review",
        "schema_version": "2.0",
        "review_id": review_id,
        "account_id": account,
        "period": bundle["period"],
        "reviewed_runs": bundle["runs"],
        "all_runs_hash_verified": all(r.get("hash_verified") for r in bundle["runs"]) if bundle["runs"] else False,
        "reviewer": {"name": reviewer, "provenance": "human", "trust": "D"},
        "invoked_by": invoked_by,
        "reviewer_identity": reviewer_identity,
        "entered_review_time": entered_review_time,
        "discord": discord,
        "reviewed_at": iso(now),
        "opinion": opinion,
        "actions": actions or [],
        "transition_notes": [
            dict(item, reviewer_note=notes.get(item["finding_key"])) for item in bundle["unexplained_transitions"]
        ],
        "provenance": "human",
        "trust": "D",
    }
    record["storage"] = {"key": key, "immutable": store.immutable}
    seal(record)
    stored = store.put_json(key, record, now)
    return record, stored
