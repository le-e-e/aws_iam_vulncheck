import json
from datetime import timedelta

import pytest

from iamcheck import registry, report, review
from iamcheck.collector import Collector
from iamcheck.config import Config
from iamcheck.evidence import Store, verify_document
from iamcheck.runner import run_scan

from .scenario import NOW, ACCOUNT, build


@pytest.fixture
def cfg(tmp_path):
    c = Config()
    c.local_evidence_dir = str(tmp_path / "evidence")
    c.home_region = "ap-northeast-2"
    c.access_analyzer_regions = ["ap-northeast-2"]
    return c


def scan(aws, cfg, store, now=NOW):
    col = Collector(client_factory=aws.factory, home_region=cfg.home_region, clock=lambda: now)
    return run_scan(col, cfg, store, now=now, trigger="test", sleep=lambda s: None)


def by_id(doc):
    return {c["check_id"]: c for c in doc["checks"]}


def test_registry_is_consistent():
    assert registry.validate() == []
    from iamcheck.checks import RUNNERS
    assert set(RUNNERS) == set(registry.CHECKS)


def test_first_scan_verdicts(cfg):
    aws, st = build()
    st.events = [
        {"id": "e-root", "name": "ConsoleLogin", "region": "us-east-1", "time": NOW - timedelta(hours=3),
         "identity": "Root", "username": "root", "response": {"ConsoleLogin": "Success"}},
        {"id": "e-mfa", "name": "DeactivateMFADevice", "region": "us-east-1", "time": NOW - timedelta(hours=2),
         "username": "alice", "params": {"userName": "alice"}},
        {"id": "e-cu", "name": "CreateUser", "region": "us-east-1", "time": NOW - timedelta(hours=1),
         "username": "alice", "params": {"userName": "temp"}},
    ]
    store = Store(cfg)
    doc, stored = scan(aws, cfg, store)
    c = by_id(doc)
    expect_fail = ["IAM-01", "IAM-02", "IAM-03", "IAM-04", "IAM-05", "IAM-06", "IAM-07", "IAM-08", "IAM-09",
                   "IAM-10", "IAM-11", "IAM-12", "IAM-13", "IAM-14", "IAM-15", "IAM-17", "IAM-18", "IAM-19", "IAM-20"]
    for cid in expect_fail:
        assert c[cid]["status"] == "FAIL", (cid, c[cid]["summary"], c[cid]["limits"])
    assert c["IAM-16"]["status"] == "INFO" and "e-cu" in c["IAM-16"]["evidence"]["cloudtrail_event_ids"]
    assert c["IAM-21"]["status"] == "INFO"
    # 세부 판정
    assert {f["key"] for f in c["IAM-04"]["findings"]} == {"user:alice"}
    assert {f["key"] for f in c["IAM-09"]["findings"]} == {"user:ghost", "role:old-role"}
    assert {f["key"] for f in c["IAM-12"]["findings"]} == {"user:alice"}
    inv = {i["name"] for i in c["IAM-12"]["data"]["privileged_inventory"]}
    assert inv == {"alice", "vendor-admin"}
    assert {f["key"] for f in c["IAM-14"]["findings"]} == {"user:alice"}   # bob 은 그룹 force-mfa
    assert any(f["data"].get("account") == "999988887777" for f in c["IAM-18"]["findings"])
    assert any(f["key"] == "analyzer:ap-northeast-2" for f in c["IAM-18"]["findings"])
    assert {f["key"] for f in c["IAM-19"]["findings"]} == {"user:alice", "role:vendor-admin", "user:ci-bot"}
    assert {f["data"]["event_id"] for f in c["IAM-20"]["findings"]} == {"e-root", "e-mfa"}
    assert "e-root" in c["IAM-02"]["evidence"]["cloudtrail_event_ids"]
    assert any("재사용" in f["message"] for f in c["IAM-08"]["findings"])
    assert c["IAM-17"]["findings"][0]["data"]["services"] == ["ec2"]
    # 통제 묶음
    ctl = {x["control_id"]: x for x in doc["controls"]}
    assert ctl["2.9.4"]["verdict"] == "자동 점검 기준 미흡"
    assert ctl["2.7.2"]["verdict"] == "증적 수집 (판정 없음)"
    assert set(doc["summary"]["immediate_alerts"]) >= {"IAM-01", "IAM-03", "IAM-13", "IAM-20"}


def test_evidence_document_integrity_and_provenance(cfg):
    aws, st = build()
    store = Store(cfg)
    doc, stored = scan(aws, cfg, store)
    assert verify_document(doc)["match"]
    saved = store.get_json(stored["key"])
    assert verify_document(saved)["match"] and saved == json.loads(json.dumps(doc))
    # 원천: RequestId, 시각, 응답 해시
    src = {s["source_id"]: s for s in doc["sources"]}
    for s in doc["sources"]:
        assert s["provenance"] == "aws_api" and s["trust"] == "A" and s["called_at"]
        assert s["request_id"]
        if s["response"] is not None:
            assert len(s["response_sha256"]) == 64
    # 모든 점검의 근거 source_id 가 실제 원천을 가리킨다
    for c in doc["checks"]:
        assert c["provenance"] == "tool_derived" and c["trust"] == "C"
        for sid in c["evidence"]["source_ids"]:
            assert sid in src
        assert c["basis"] and c["reverify"]
    # 자격 증명 보고서 CSV 원본 해시
    cred = [s for s in doc["sources"] if s["operation"] == "get_credential_report"][0]
    assert cred["derived"]["rows"] == 5
    # 변조하면 검증 실패
    saved["checks"][0]["status"] = "PASS"
    assert not verify_document(saved)["match"]
    # 비밀값은 남기지 않는다
    assert "discord_webhook_url" not in doc["config"]


def test_fail_to_pass_transition_with_cloudtrail(cfg):
    aws, st = build()
    store = Store(cfg)
    first, _ = scan(aws, cfg, store, now=NOW)
    # 다음 날: alice MFA 설정, 루트 키 삭제, ghost 삭제(이벤트 없음)
    later = NOW + timedelta(days=1)
    st.alice_mfa = "true"
    st.root_keys = 0
    st.events = [
        {"id": "e-enable", "name": "EnableMFADevice", "region": "us-east-1", "time": NOW + timedelta(hours=5),
         "username": "alice", "params": {"userName": "alice", "serialNumber": "arn:aws:iam::1:mfa/alice"}},
        {"id": "e-delkey", "name": "DeleteAccessKey", "region": "us-east-1", "time": NOW + timedelta(hours=6),
         "identity": "Root", "username": "root", "params": {"accessKeyId": "AKIAROOT"}},
    ]
    second, _ = scan(aws, cfg, store, now=later)
    rem = second["remediation"]
    assert rem["previous_run"]["content_sha256"] == first["integrity"]["content_sha256"]
    assert second["chain"]["previous_run"]["hash_verified"] is True
    t = {(x["check_id"], x["finding_key"]): x for x in rem["transitions"]}
    mfa = t[("IAM-04", "user:alice")]
    assert mfa["verification"] == "cloudtrail_matched" and mfa["evidence_events"][0]["event_id"] == "e-enable"
    assert mfa["trust"] == "B"
    rootkey = t[("IAM-01", "root:access-key")]
    assert rootkey["verification"] == "cloudtrail_matched"
    # 이벤트 조회 창은 직전 실행 이후
    assert mfa["window"]["start"].startswith("2026-12-12T00:00:00")
    assert by_id(second)["IAM-22"]["data"]["transitions"] == len(rem["transitions"])


def test_unexplained_transition_needs_reviewer_note(cfg):
    aws, st = build()
    store = Store(cfg)
    scan(aws, cfg, store, now=NOW)
    st.alice_mfa = "true"      # 이벤트 없이 바뀜
    second, _ = scan(aws, cfg, store, now=NOW + timedelta(days=1))
    t = [x for x in second["remediation"]["transitions"] if x["finding_key"] == "user:alice" and x["check_id"] == "IAM-04"][0]
    assert t["verification"] == "unexplained" and t["reviewer_note"] is None


def test_weekly_review_binds_run_hashes(cfg):
    aws, st = build()
    store = Store(cfg)
    hashes = []
    for d in range(3):
        if d == 1:
            st.alice_mfa = "true"
        doc, _ = scan(aws, cfg, store, now=NOW + timedelta(days=d))
        hashes.append(doc["integrity"]["content_sha256"])
    end = NOW + timedelta(days=3)
    bundle = review.build_bundle(store, ACCOUNT, end, 7)
    assert [r["content_sha256"] for r in bundle["runs"]] == hashes
    assert all(r["hash_verified"] for r in bundle["runs"])
    assert bundle["unexplained_transitions"]
    rec, stored = review.create_record(store, ACCOUNT, "보안담당 이승재", "루트 MFA 미설정 건 조치 요청",
                                       actions=[{"item": "IAM-03", "action": "루트 MFA 설정 요청", "owner": "infra"}],
                                       transition_notes={"user:alice": "alice 가 직접 MFA 등록, 콘솔 화면 확인"},
                                       period_end=end.isoformat(), cadence_days=7, now=end)
    assert rec["trust"] == "D" and rec["all_runs_hash_verified"]
    assert [r["content_sha256"] for r in rec["reviewed_runs"]] == hashes
    assert rec["transition_notes"][0]["reviewer_note"].startswith("alice")
    assert verify_document(store.get_json(stored["key"]))["match"]
    # 다음 실행은 검토 기록을 본다
    doc, _ = scan(aws, cfg, store, now=end + timedelta(hours=1))
    assert doc["review_status"]["last_review_key"] == stored["key"]
    assert doc["review_status"]["overdue"] is False
    later, _ = scan(aws, cfg, store, now=end + timedelta(days=8))
    assert later["review_status"]["overdue"] is True


def test_review_cadence_is_config(cfg):
    cfg.review_cadence_days = 14
    aws, st = build()
    store = Store(cfg)
    doc, _ = scan(aws, cfg, store)
    assert doc["review_status"]["cadence_days"] == 14


def test_tampered_previous_run_is_not_used(cfg):
    aws, st = build()
    store = Store(cfg)
    first, stored = scan(aws, cfg, store)
    import os
    path = os.path.join(cfg.local_evidence_dir, stored["key"])
    d = json.load(open(path, encoding="utf-8"))
    d["checks"][0]["status"] = "PASS"
    open(path, "w", encoding="utf-8").write(json.dumps(d))
    second, _ = scan(aws, cfg, store, now=NOW + timedelta(days=1))
    assert second["chain"]["previous_run"]["hash_verified"] is False
    assert second["remediation"]["previous_run"] is None


def test_report_is_built_from_json(cfg):
    aws, st = build()
    store = Store(cfg)
    doc, _ = scan(aws, cfg, store)
    html = report.render_html(doc)
    assert doc["integrity"]["content_sha256"] in html
    assert "해시 검증" in html and "일치" in html
    assert html.index("1. 요약") < html.index("2. 통제별 결과") < html.index("부록 A")
    for ctl in registry.CONTROLS:
        assert ctl in html
    doc["summary"]["by_status"]["FAIL"] = 0
    assert "불일치" in report.render_html(doc)


def test_api_errors_become_error_status(cfg):
    aws, st = build()
    del aws.handlers[("iam", "get_account_authorization_details")]
    store = Store(cfg)
    doc, _ = scan(aws, cfg, store)
    c = by_id(doc)
    assert c["IAM-07"]["status"] == "ERROR"
    assert "AccessDenied" in c["IAM-07"]["summary"]
    ctl = {x["control_id"]: x for x in doc["controls"]}
    assert ctl["2.5.1"]["verdict"] in ("자동 점검 기준 미흡", "일부 점검 불가")


def test_discord_payload_reads_from_json(cfg):
    from iamcheck import notify
    aws, st = build()
    doc, _ = scan(aws, cfg, Store(cfg))
    p = notify.discord_payload(doc)
    emb = p["embeds"][0]
    assert emb["title"].startswith("[즉시 확인]")
    assert len(emb["fields"]) <= 25 and all(len(f["value"]) <= 1024 for f in emb["fields"])
    assert emb["fields"][0]["name"].startswith(("IAM-01", "IAM-03", "IAM-13", "IAM-20"))


def test_good_account_passes(cfg):
    aws, st = build()
    st.root_mfa, st.root_keys = 1, 0
    st.trail_validation = True
    st.password_policy = {"MinimumPasswordLength": 12, "RequireNumbers": True, "RequireSymbols": True,
                          "RequireLowercaseCharacters": True, "MaxPasswordAge": 90, "PasswordReusePrevention": 5}
    st.analyzers = []
    doc, _ = scan(aws, cfg, Store(cfg))
    c = by_id(doc)
    for cid in ("IAM-01", "IAM-03", "IAM-13"):
        assert c[cid]["status"] == "PASS", c[cid]
    assert not any(f["key"].startswith("account:") for f in c["IAM-08"]["findings"])


def test_event_lookup_failure_is_not_pass(cfg):
    aws, st = build()
    del aws.handlers[("cloudtrail", "lookup_events")]
    doc, _ = scan(aws, cfg, Store(cfg))
    c = by_id(doc)
    assert c["IAM-16"]["status"] == "ERROR"
    assert c["IAM-20"]["status"] == "ERROR"
    # 루트 사용은 자격 증명 보고서로 판정하고, 이벤트 조회 실패는 한계로 남긴다
    assert c["IAM-02"]["status"] == "FAIL" and any("조회 실패" in l for l in c["IAM-02"]["limits"])


def test_policy_json_covers_every_call_and_is_read_only(cfg):
    import os
    import boto3
    aws, st = build()
    scan(aws, cfg, Store(cfg))
    root = os.path.dirname(os.path.dirname(__file__))
    policy = json.load(open(os.path.join(root, "policy.json"), encoding="utf-8"))
    allowed = set()
    for s in policy["Statement"]:
        acts = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
        allowed.update(acts)
    prefix = {"accessanalyzer": "access-analyzer"}
    needed = set()
    for service, method, region, params in aws.calls:
        if service == "sts":      # GetCallerIdentity 는 권한이 필요 없다
            continue
        api = boto3.client(service, region_name="us-east-1", aws_access_key_id="x",
                           aws_secret_access_key="x").meta.method_to_api_mapping[method]
        needed.add("%s:%s" % (prefix.get(service, service), api))
    assert needed <= allowed, needed - allowed
    # IAM·CloudTrail·Access Analyzer 쪽은 읽기 작업만
    for a in allowed:
        if a.split(":")[0] in ("iam", "cloudtrail", "access-analyzer"):
            assert a.split(":")[1].startswith(("Get", "List", "Describe", "Lookup", "Generate")), a


def test_docs_list_every_check_and_control():
    import pathlib
    from iamcheck.registry import CHECKS, CONTROLS
    root = pathlib.Path(__file__).resolve().parent.parent
    readme = (root / "README.MD").read_text(encoding="utf-8")
    mapping = (root / "docs" / "ISMS-P_mapping.md").read_text(encoding="utf-8")
    for check_id in CHECKS:
        assert check_id in readme, check_id
        assert check_id in mapping, check_id
    for control_id in CONTROLS:
        assert control_id in mapping, control_id
