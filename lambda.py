"""AWS Lambda 진입점.

이벤트
- EventBridge 스케줄(기본)       : {"action": "scan"} 또는 아무 이벤트 → 일일 점검, 증적 저장, 알림
- 주간 검토 묶음 만들기          : {"action": "review_bundle"} → 이번 주기 실행 문서·해시 목록, Discord 검토 요청
- 검토 기록 남기기               : {"action": "submit_review", "reviewer": "...", "opinion": "...",
                                    "actions": [...], "transition_notes": {"finding_key": "메모"}, "period_end": "ISO8601"}
- 저장된 문서 해시 재확인        : {"action": "verify", "key": "..."}

핸들러 이름은 기존과 같은 lambda.lambda_handler 다.
"""
import json
from datetime import datetime, timezone

import boto3

from iamcheck import notify, report, review
from iamcheck.collector import Collector, iso
from iamcheck.config import Config
from iamcheck.evidence import Store, verify_document
from iamcheck.runner import run_scan


def _store(cfg):
    s3 = boto3.client("s3", region_name=cfg.home_region) if cfg.evidence_bucket else None
    return Store(cfg, s3_client=s3)


def _account():
    return boto3.client("sts").get_caller_identity()["Account"]


def handle_scan(cfg, store, event, context):
    collector = Collector(home_region=cfg.home_region)
    doc, stored = run_scan(collector, cfg, store, trigger=(event or {}).get("source") or "manual",
                           lambda_context=context)
    html = report.render_html(doc)
    report_info = store.put(store.report_key(doc["storage"]["key"]), html.encode("utf-8"), "text/html",
                            datetime.now(timezone.utc))
    notify.send_discord(cfg.discord_webhook_url, notify.discord_payload(doc))
    if cfg.sender_email and cfg.recipient_email:
        try:
            subject = ("[즉시 확인] " if doc["summary"]["immediate_alerts"] else "") + \
                      "ISMS-P IAM 점검 보고서 %s" % doc["run"]["started_at"][:10]
            notify.send_email(boto3.client("ses", region_name=cfg.ses_region), cfg.sender_email,
                              cfg.recipient_email, subject, html)
        except Exception as e:
            print("메일 전송 실패: %s" % e)
    print(json.dumps({"run_key": stored["key"], "sha256": doc["integrity"]["content_sha256"],
                      "summary": doc["summary"]}, ensure_ascii=False))
    return {"statusCode": 200, "body": {"run_key": stored["key"], "report_key": report_info["key"],
                                        "content_sha256": doc["integrity"]["content_sha256"],
                                        "summary": doc["summary"]}}


def lambda_handler(event, context):
    cfg = Config.from_env()
    store = _store(cfg)
    action = (event or {}).get("action", "scan")

    if action == "scan":
        return handle_scan(cfg, store, event, context)

    if action == "review_bundle":
        bundle = review.build_bundle(store, _account(), datetime.now(timezone.utc), cfg.review_cadence_days)
        notify.send_discord(cfg.discord_webhook_url, notify.review_bundle_payload(bundle))
        return {"statusCode": 200, "body": bundle}

    if action == "submit_review":
        invoked_by = {"lambda_request_id": getattr(context, "aws_request_id", None),
                      "identity": getattr(getattr(context, "identity", None), "cognito_identity_id", None)}
        record, stored = review.create_record(
            store, _account(), event.get("reviewer"), event.get("opinion"), actions=event.get("actions"),
            transition_notes=event.get("transition_notes"), period_end=event.get("period_end"),
            cadence_days=cfg.review_cadence_days, invoked_by=invoked_by)
        return {"statusCode": 200, "body": {"review_key": stored["key"],
                                            "content_sha256": record["integrity"]["content_sha256"],
                                            "runs_reviewed": len(record["reviewed_runs"]),
                                            "all_runs_hash_verified": record["all_runs_hash_verified"]}}

    if action == "verify":
        doc = store.get_json(event["key"])
        return {"statusCode": 200, "body": verify_document(doc)}

    return {"statusCode": 400, "body": "알 수 없는 action: %s" % action}
