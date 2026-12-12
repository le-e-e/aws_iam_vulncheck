"""Discord 검토 폼: 서명 확인, 모달, 기록 저장 (실제 Discord·AWS 없이)."""
import base64
import json
import time
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from iamcheck import discord
from iamcheck.config import Config
from iamcheck.evidence import Store, verify_document
from iamcheck.collector import Collector
from iamcheck.runner import run_scan

from .scenario import ACCOUNT, NOW, build

APP_ID = "1111"
GUILD = "2222"
REVIEWER_ID = "3333"


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def cfg(tmp_path, key):
    c = Config()
    c.local_evidence_dir = str(tmp_path / "evidence")
    c.access_analyzer_regions = ["ap-northeast-2"]
    c.discord_application_id = APP_ID
    c.discord_public_key = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    c.discord_guild_id = GUILD
    c.reviewer_map_json = json.dumps({REVIEWER_ID: {"name": "이승재", "role": "보안담당",
                                                    "iam_principal": "arn:aws:iam::%s:user/lsj" % ACCOUNT}})
    return c


@pytest.fixture
def http(monkeypatch):
    calls = []

    def fake(method, url, payload=None, bot_token=None, timeout=10):
        calls.append((method, url, payload, bot_token))
        return 200, {}
    monkeypatch.setattr(discord, "HTTP", fake)
    return calls


def signed_event(key, payload, ts=None, tamper=False):
    ts = str(int(time.time()) if ts is None else ts)
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    sig = key.sign(ts.encode() + body).hex()
    if tamper:
        body = body.replace(b"\xec\x9d\x98\xea\xb2\xac", b"\xeb\xac\xb8\xec\xa0\x9c")   # "의견" → "문제"
    return {"headers": {"X-Signature-Ed25519": sig, "X-Signature-Timestamp": ts, "content-type": "application/json"},
            "body": base64.b64encode(body).decode(), "isBase64Encoded": True,
            "requestContext": {"http": {"method": "POST"}}}


def submit_payload(user_id=REVIEWER_ID, when="2026-12-12 14:30", opinion="이번 주 검토 의견",
                   period="20261212T000000Z"):
    rows = [(discord.FIELD_TIME, when), (discord.FIELD_ACTIONS, "- alice MFA 등록 요청\n- ci-bot 키 교체"),
            (discord.FIELD_OPINION, opinion), (discord.FIELD_NOTES, "user:alice: 콘솔에서 직접 조치")]
    return {"type": 5, "id": "9001", "application_id": APP_ID, "token": "tok", "guild_id": GUILD,
            "channel_id": "4444", "member": {"user": {"id": user_id, "username": "lsj", "global_name": "승재"}},
            "data": {"custom_id": discord.MODAL_PREFIX + period,
                     "components": [{"type": 1, "components": [{"type": 4, "custom_id": k, "value": v}]}
                                    for k, v in rows]}}


def body(resp):
    return json.loads(resp["body"])


def handle(event, cfg, store, **kw):
    return discord.handle_interaction(event, cfg, store, lambda: ACCOUNT, **kw)


def seed_runs(cfg, store):
    aws, st = build()
    for d in (3, 2):
        col = Collector(client_factory=aws.factory, home_region=cfg.home_region, clock=lambda d=d: NOW - timedelta(days=d))
        run_scan(col, cfg, store, now=NOW - timedelta(days=d), trigger="test", sleep=lambda s: None)


def test_valid_signature_ping(cfg, key):
    resp = handle(signed_event(key, {"type": 1}), cfg, Store(cfg))
    assert resp["statusCode"] == 200 and body(resp) == {"type": 1}


def test_bad_signature_and_stale_timestamp_rejected(cfg, key):
    other = Ed25519PrivateKey.generate()
    assert handle(signed_event(other, {"type": 1}), cfg, Store(cfg))["statusCode"] == 401
    assert handle(signed_event(key, {"type": 1}, ts=int(time.time()) - 3600), cfg, Store(cfg))["statusCode"] == 401
    tampered = signed_event(key, submit_payload(), tamper=True)
    assert handle(tampered, cfg, Store(cfg))["statusCode"] == 401
    unsigned = {"headers": {}, "body": "{}", "requestContext": {"http": {"method": "POST"}}}
    assert discord.is_interaction_request(unsigned)
    assert handle(unsigned, cfg, Store(cfg))["statusCode"] == 401


def test_button_opens_modal_for_mapped_user_only(cfg, key):
    press = {"type": 3, "id": "1", "application_id": APP_ID, "token": "t", "guild_id": GUILD,
             "member": {"user": {"id": REVIEWER_ID, "username": "lsj"}},
             "data": {"custom_id": discord.OPEN_PREFIX + "20261212T000000Z", "component_type": 2}}
    m = body(handle(signed_event(key, press), cfg, Store(cfg)))
    assert m["type"] == 9 and len(m["data"]["components"]) == 4
    assert m["data"]["custom_id"] == discord.MODAL_PREFIX + "20261212T000000Z"
    assert all(len(r["components"][0]["label"]) <= 45 for r in m["data"]["components"])
    cfg.require_reviewer_mapping = True
    press["member"]["user"]["id"] = "5555"
    r = body(handle(signed_event(key, press), cfg, Store(cfg)))
    assert r["type"] == 4 and r["data"]["flags"] == 64 and "대응표" in r["data"]["content"]


def test_other_guild_rejected(cfg, key):
    p = submit_payload()
    p["guild_id"] = "9999"
    r = body(handle(signed_event(key, p), cfg, Store(cfg)))
    assert r["type"] == 4 and "서버" in r["data"]["content"]


def test_modal_submit_stores_record_with_signed_request(cfg, key):
    store = Store(cfg)
    seed_runs(cfg, store)
    cfg.discord_async = False
    event = signed_event(key, submit_payload())
    r = body(handle(event, cfg, store))
    assert r["type"] == 4 and "저장했습니다" in r["data"]["content"]
    rec = store.get_json(store.latest_review(ACCOUNT))
    assert verify_document(rec)["match"]
    assert rec["reviewer"]["name"] == "이승재" and rec["opinion"] == "이번 주 검토 의견"
    assert rec["actions"] == ["alice MFA 등록 요청", "ci-bot 키 교체"]
    assert rec["entered_review_time"]["parsed"] == "2026-12-12T05:30:00Z"   # KST 14:30
    assert len(rec["reviewed_runs"]) == 2 and rec["all_runs_hash_verified"]
    d = rec["discord"]
    assert d["user_id"] == REVIEWER_ID and d["interaction_id"] == "9001" and d["guild_id"] == GUILD
    ident = rec["reviewer_identity"]
    assert ident["mapped"] and ident["mapped_iam_principal"].endswith("user/lsj")
    assert ident["mapping_source"]["kind"] == "env" and ident["trust"] == "D"
    # 기록에 남은 원문과 서명만으로 나중에 다시 검증된다
    raw = base64.b64decode(d["raw_body_base64"])
    discord.verify_signature(cfg.discord_public_key, d["signature_ed25519"], str(d["signature_timestamp"]), raw,
                             now=d["signature_timestamp"])
    import hashlib
    assert hashlib.sha256(raw).hexdigest() == d["raw_body_sha256"]


def test_bad_review_time_is_rejected_without_record(cfg, key):
    store = Store(cfg)
    cfg.discord_async = False
    r = body(handle(signed_event(key, submit_payload(when="내일 오후")), cfg, store))
    assert r["type"] == 4 and "형식" in r["data"]["content"]
    assert store.latest_review(ACCOUNT) is None


def test_async_submit_records_once_and_updates_discord(cfg, key, http):
    store = Store(cfg)
    seed_runs(cfg, store)
    jobs = []
    r = body(handle(signed_event(key, submit_payload()), cfg, store, invoke_async=jobs.append))
    assert r == {"type": 5, "data": {"flags": 64}} and len(jobs) == 1
    out = discord.finish_async(jobs[0], cfg, store, ACCOUNT)
    assert out["review_key"].endswith("discord-9001.json")
    assert http[-1][0] == "PATCH" and "/webhooks/%s/tok/messages/@original" % APP_ID in http[-1][1]
    # 같은 요청이 다시 와도 기록은 하나
    again = discord.finish_async(jobs[0], cfg, store, ACCOUNT)
    assert again["review_key"] == out["review_key"]
    assert "이미 저장된" in http[-1][2]["content"]
    # 직접 호출로 내용을 바꾸면 서명 확인에서 걸린다
    forged = dict(jobs[0])
    raw = base64.b64decode(forged["raw_body_b64"]).replace("이번 주".encode(), "조작".encode())
    forged["raw_body_b64"] = base64.b64encode(raw).decode()
    bad = discord.finish_async(forged, cfg, store, ACCOUNT)
    assert "error" in bad


def test_unmapped_user_rejected_when_required(cfg, key):
    cfg.require_reviewer_mapping = True
    cfg.discord_async = False
    store = Store(cfg)
    r = body(handle(signed_event(key, submit_payload(user_id="5555")), cfg, store))
    assert "대응표" in r["data"]["content"] and store.latest_review(ACCOUNT) is None


def test_reviewer_map_from_s3_records_version(cfg):
    class Body:
        def __init__(self, b): self.b = b
        def read(self): return self.b

    class S3:
        def get_object(self, Bucket, Key):
            assert (Bucket, Key) == ("map-bucket", "reviewer-map/discord.json")
            return {"Body": Body(json.dumps({REVIEWER_ID: {"name": "이승재"}}).encode()), "VersionId": "v7",
                    "ETag": '"e"'}
    cfg.reviewer_map_json = ""
    cfg.reviewer_map_bucket, cfg.reviewer_map_key = "map-bucket", "reviewer-map/discord.json"
    mapping, source = discord.load_reviewer_map(cfg, S3())
    ident, ok = discord.resolve_identity({"id": REVIEWER_ID, "username": "lsj"}, mapping, source, cfg)
    assert ok and ident["mapped_person"] == "이승재" and source["version_id"] == "v7" and len(source["sha256"]) == 64


def test_review_request_button_uses_bot(cfg, http):
    cfg.discord_bot_token, cfg.discord_review_channel_id = "bot-secret", "4444"
    bundle = {"period": {"start": "2026-12-05T00:00:00Z", "end": "2026-12-12T00:00:00Z", "cadence_days": 7},
              "runs": [], "unexplained_transitions": [{"check_id": "IAM-04", "finding_key": "user:alice"}]}
    discord.post_review_request(cfg, bundle)
    method, url, payload, token = http[-1]
    assert method == "POST" and url.endswith("/channels/4444/messages") and token == "bot-secret"
    button = payload["components"][0]["components"][0]
    assert button["custom_id"] == discord.OPEN_PREFIX + "20261212T000000Z"
    assert "user:alice" in payload["embeds"][0]["description"]
    assert "discord_bot_token" not in cfg.public_dict()


def test_lambda_handler_rejects_unsigned_http(monkeypatch, tmp_path, key):
    import importlib.util, os
    root = os.path.dirname(os.path.dirname(__file__))
    spec = importlib.util.spec_from_file_location("lambda_main", os.path.join(root, "lambda.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setenv("LOCAL_EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("DISCORD_PUBLIC_KEY", key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex())
    monkeypatch.delenv("EVIDENCE_BUCKET", raising=False)
    unsigned = {"headers": {"content-type": "application/json"}, "body": '{"action": "scan"}',
                "requestContext": {"http": {"method": "POST"}}}
    assert mod.lambda_handler(unsigned, None)["statusCode"] == 401
    ping = mod.lambda_handler(signed_event(key, {"type": 1}), None)
    assert json.loads(ping["body"]) == {"type": 1}


def test_policy_allows_new_discord_path_only():
    import os
    root = os.path.dirname(os.path.dirname(__file__))
    pol = json.load(open(os.path.join(root, "policy.json"), encoding="utf-8"))
    by_sid = {s["Sid"]: s for s in pol["Statement"]}
    assert by_sid["InvokeSelfForDiscordReview"]["Action"] == "lambda:InvokeFunction"
    assert "*" not in by_sid["InvokeSelfForDiscordReview"]["Resource"]
    assert by_sid["ReadReviewerMap"]["Action"] == "s3:GetObject"
    # 대응표는 증적 접두어 밖에 두고 도구는 읽기만 한다 (도구가 대응표를 고칠 수 없게)
    assert "isms-p-evidence" not in by_sid["ReadReviewerMap"]["Resource"]
