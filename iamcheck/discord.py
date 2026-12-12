"""Discord 검토 입력 (버튼 → 모달 → 검토 기록).

흐름
1. 주간 review_bundle 이 검토 요청 메시지를 보낸다. 봇 토큰이 있으면 "검토 기록 입력" 버튼을 붙인다.
   (사용자가 만든 채널 웹후크로는 버튼을 보낼 수 없다.) 봇 토큰이 없으면 /isms-review 명령을 쓴다.
2. 버튼이나 명령을 누르면 Discord 가 상호작용 엔드포인트(Lambda 함수 URL)로 서명된 요청을 보낸다.
   모든 요청은 애플리케이션 공개 키로 Ed25519 서명을 확인하고, 서명 시각이 오래됐으면 거절한다.
3. 모달(검토 일시, 조치 내역, 검토 의견, 실패→통과 메모)을 제출하면 검토 기록을 만든다.
   기록에는 Discord 가 서명한 요청 원문, 서명, 서명 시각, 사용자 ID 를 그대로 남긴다.
   그래서 나중에도 공개 키만 있으면 "이 내용을 이 Discord 계정이 이 시각에 제출했다"를 다시 검증할 수 있다.

신원의 한계
- 증명되는 것은 "그 Discord 계정이 제출했다"까지다. 계정 주인이 누구인지는 Discord 계정 보안
  (비밀번호, 2단계 인증)과 아래 대응표에 달려 있다. IAM·SSO 로 인증한 호출보다 약하다.
- 대응표(Discord 사용자 ID → 사람·IAM 주체)는 기록 당시의 버전 정보와 해시를 함께 남긴다.
  대응표 자체는 관리자만 고칠 수 있게 보호하고 변경 이력을 남겨야 한다.
"""
import base64
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .collector import iso

API = "https://discord.com/api/v10"
USER_AGENT = "DiscordBot (https://github.com/le-e-e/aws_iam_vulncheck, 2.0)"

OPEN_PREFIX = "isms-review:open:"
MODAL_PREFIX = "isms-review:modal:"
COMMAND_NAME = "isms-review"
TOKEN_LIFETIME_SECONDS = 900      # Discord 상호작용 토큰 유효 시간 (15분)
EPHEMERAL = 64

FIELD_TIME = "review_time"
FIELD_ACTIONS = "actions"
FIELD_OPINION = "opinion"
FIELD_NOTES = "transition_notes"


class SignatureError(Exception):
    pass


# ---------------------------------------------------------------- HTTP (테스트에서 바꿔 끼운다)
def _http(method, url, payload=None, bot_token=None, timeout=10):
    headers = {"User-Agent": USER_AGENT}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if bot_token:
        headers["Authorization"] = "Bot " + bot_token
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read()
        return resp.status, (json.loads(body) if body else None)


HTTP = _http


# ---------------------------------------------------------------- 서명
def verify_signature(public_key_hex, signature_hex, timestamp, body, now=None, max_age=300):
    """Discord 의 X-Signature-Ed25519 / X-Signature-Timestamp 를 확인한다. 실패하면 SignatureError."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not public_key_hex:
        raise SignatureError("DISCORD_PUBLIC_KEY 가 설정되지 않았다")
    if not signature_hex or not timestamp:
        raise SignatureError("서명 헤더가 없다")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        key.verify(bytes.fromhex(signature_hex), timestamp.encode("utf-8") + body)
    except (InvalidSignature, ValueError) as e:
        raise SignatureError("서명이 맞지 않는다") from e
    try:
        ts = int(timestamp)
    except ValueError:
        raise SignatureError("서명 시각 형식이 잘못됐다")
    now = time.time() if now is None else now
    if abs(now - ts) > max_age:
        raise SignatureError("서명 시각이 너무 오래됐거나 미래다")
    return ts


def public_key_fingerprint(public_key_hex):
    return hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest() if public_key_hex else None


# ---------------------------------------------------------------- 요청 꺼내기
def is_interaction_request(event):
    """함수 URL(HTTP)로 들어온 요청은 모두 Discord 요청으로 보고 서명을 확인한다.
    서명 없는 HTTP 요청이 점검(scan)이나 다른 동작으로 빠지지 않게 하기 위해서다."""
    event = event or {}
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    return "x-signature-ed25519" in headers or ("requestContext" in event and "http" in event["requestContext"])


def raw_request(event):
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    body = event.get("body") or ""
    raw = base64.b64decode(body) if event.get("isBase64Encoded") else body.encode("utf-8")
    return headers.get("x-signature-ed25519"), headers.get("x-signature-timestamp"), raw


def _response(status, payload):
    return {"statusCode": status, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(payload, ensure_ascii=False)}


def _ephemeral(text):
    return {"type": 4, "data": {"content": text[:1900], "flags": EPHEMERAL}}


def _user(interaction):
    u = (interaction.get("member") or {}).get("user") or interaction.get("user") or {}
    return {"id": u.get("id"), "username": u.get("username"), "global_name": u.get("global_name")}


# ---------------------------------------------------------------- 대응표
def load_reviewer_map(cfg, s3_client=None):
    """(대응표, 출처). 출처에는 어떤 버전을 썼는지 남긴다."""
    if cfg.reviewer_map_bucket and cfg.reviewer_map_key:
        resp = s3_client.get_object(Bucket=cfg.reviewer_map_bucket, Key=cfg.reviewer_map_key)
        raw = resp["Body"].read()
        return json.loads(raw.decode("utf-8")), {
            "kind": "s3", "bucket": cfg.reviewer_map_bucket, "key": cfg.reviewer_map_key,
            "version_id": resp.get("VersionId"), "etag": resp.get("ETag"),
            "last_modified": iso(resp["LastModified"]) if resp.get("LastModified") else None,
            "sha256": hashlib.sha256(raw).hexdigest()}
    if cfg.reviewer_map_json:
        raw = cfg.reviewer_map_json.encode("utf-8")
        return json.loads(cfg.reviewer_map_json), {"kind": "env", "sha256": hashlib.sha256(raw).hexdigest()}
    return {}, None


def resolve_identity(user, mapping, source, cfg):
    """(신원 기록, 허용 여부)."""
    entry = mapping.get(user["id"]) if user.get("id") else None
    identity = {
        "method": "discord_account",
        "discord_user_id": user.get("id"),
        "discord_username": user.get("username"),
        "mapped": bool(entry),
        "mapped_person": (entry or {}).get("name"),
        "mapped_iam_principal": (entry or {}).get("iam_principal"),
        "mapped_role": (entry or {}).get("role"),
        "mapping_source": source,
        "mapping_required": cfg.require_reviewer_mapping,
        "assurance": ("Discord 가 서명한 요청으로 'Discord 계정 %s 이 제출했다'까지 검증된다. "
                      "계정 주인이 누구인지는 Discord 계정 보안과 대응표에 달려 있어 IAM·SSO 인증보다 약하다."
                      % (user.get("id") or "?")),
        "provenance": "human",
        "trust": "D",
    }
    allowed = bool(entry) or not cfg.require_reviewer_mapping
    return identity, allowed


# ---------------------------------------------------------------- 모달
def period_token(dt):
    return dt.strftime("%Y%m%dT%H%M%SZ") if dt else "now"


def parse_period(token):
    if not token or token == "now":
        return None
    return datetime.strptime(token, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)


def modal(period):
    def text(custom_id, label, style, required, placeholder, max_length):
        return {"type": 1, "components": [{"type": 4, "custom_id": custom_id, "label": label, "style": style,
                                           "required": required, "placeholder": placeholder,
                                           "max_length": max_length}]}
    return {"type": 9, "data": {
        "custom_id": MODAL_PREFIX + period,
        "title": "IAM 점검 주간 검토 기록",
        "components": [
            text(FIELD_TIME, "검토 일시 (예: 2026-12-12 14:30)", 1, True, "YYYY-MM-DD HH:MM", 16),
            text(FIELD_ACTIONS, "조치 내역 (한 줄에 하나)", 2, False, "예: alice MFA 등록 요청", 4000),
            text(FIELD_OPINION, "검토 의견", 2, True, "이번 주 점검 결과에 대한 의견", 4000),
            text(FIELD_NOTES, "근거 없는 실패→통과 메모 (finding_key: 메모)", 2, False,
                 "user:alice: 콘솔에서 직접 조치", 4000),
        ]}}


def modal_values(interaction):
    values = {}
    for row in (interaction.get("data") or {}).get("components", []):
        for comp in row.get("components", []):
            values[comp.get("custom_id")] = (comp.get("value") or "").strip()
    return values


def parse_review_time(text, tz_name):
    from zoneinfo import ZoneInfo
    text = (text or "").strip()
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M", "%Y.%m.%d %H:%M", "%Y/%m/%d %H:%M"):
        try:
            local = datetime.strptime(text, fmt).replace(tzinfo=ZoneInfo(tz_name))
            return local.astimezone(timezone.utc)
        except ValueError:
            continue
    raise ValueError("검토 일시는 2026-12-12 14:30 형식으로 입력해 주세요.")


def parse_lines(text):
    return [line.strip(" -•\t") for line in (text or "").splitlines() if line.strip(" -•\t")]


def parse_notes(text):
    notes = {}
    for line in parse_lines(text):
        key, sep, note = line.rpartition(": ")
        if sep and key:
            notes[key.strip()] = note.strip()
    return notes


def _check_submission(values, cfg):
    when = parse_review_time(values.get(FIELD_TIME), cfg.review_timezone)
    if not values.get(FIELD_OPINION):
        raise ValueError("검토 의견을 입력해 주세요.")
    return when


# ---------------------------------------------------------------- 엔드포인트
def handle_interaction(event, cfg, store, account_fn, invoke_async=None, s3_client=None, now=None):
    """Lambda 함수 URL 로 들어온 Discord 요청 처리. 반환값은 함수 URL 응답."""
    signature, timestamp, raw = raw_request(event)
    try:
        verify_signature(cfg.discord_public_key, signature, timestamp, raw, now=now,
                         max_age=cfg.discord_max_skew_seconds)
    except SignatureError as e:
        print("Discord 서명 거절: %s" % e)
        return _response(401, {"error": "invalid request signature"})

    interaction = json.loads(raw.decode("utf-8"))
    itype = interaction.get("type")
    if itype == 1:                                            # PING
        return _response(200, {"type": 1})
    if cfg.discord_guild_id and interaction.get("guild_id") != cfg.discord_guild_id:
        return _response(200, _ephemeral("이 서버에서는 검토 기록을 받지 않습니다."))

    user = _user(interaction)
    data = interaction.get("data") or {}
    custom_id = data.get("custom_id") or ""

    opens = (itype == 3 and custom_id.startswith(OPEN_PREFIX)) or (itype == 2 and data.get("name") == COMMAND_NAME)
    if opens:
        mapping, source = load_reviewer_map(cfg, s3_client)
        _, allowed = resolve_identity(user, mapping, source, cfg)
        if not allowed:
            return _response(200, _ephemeral("검토자 대응표에 없는 계정이라 검토 기록을 받을 수 없습니다."))
        period = custom_id[len(OPEN_PREFIX):] if itype == 3 else "now"
        return _response(200, modal(period))

    if itype == 5 and custom_id.startswith(MODAL_PREFIX):
        values = modal_values(interaction)
        try:
            _check_submission(values, cfg)
        except ValueError as e:
            return _response(200, _ephemeral(str(e)))
        mapping, source = load_reviewer_map(cfg, s3_client)
        _, allowed = resolve_identity(user, mapping, source, cfg)
        if not allowed:
            return _response(200, _ephemeral("검토자 대응표에 없는 계정이라 검토 기록을 받을 수 없습니다."))
        job = {"action": "discord_review_record", "signature": signature, "timestamp": timestamp,
               "raw_body_b64": base64.b64encode(raw).decode("ascii")}
        if cfg.discord_async and invoke_async:
            invoke_async(job)
            return _response(200, {"type": 5, "data": {"flags": EPHEMERAL}})
        record, stored = record_submission(job, cfg, store, account_fn(), s3_client=s3_client, now=now)
        return _response(200, _ephemeral(result_text(record, stored)))

    return _response(200, _ephemeral("알 수 없는 요청입니다."))


def record_submission(job, cfg, store, account, s3_client=None, now=None):
    """서명을 다시 확인하고 검토 기록을 저장한다. 비동기 호출에서도 서명을 다시 보므로
    Lambda 를 직접 호출할 수 있는 사람이라도 내용을 꾸며낼 수 없다."""
    raw = base64.b64decode(job["raw_body_b64"])
    now_ts = time.time() if now is None else now
    ts = verify_signature(cfg.discord_public_key, job.get("signature"), job.get("timestamp"), raw, now=now_ts,
                          max_age=TOKEN_LIFETIME_SECONDS)
    interaction = json.loads(raw.decode("utf-8"))
    if (interaction.get("type") != 5 or not ((interaction.get("data") or {}).get("custom_id") or "")
            .startswith(MODAL_PREFIX)):
        raise SignatureError("검토 모달 제출이 아니다")
    if cfg.discord_guild_id and interaction.get("guild_id") != cfg.discord_guild_id:
        raise SignatureError("허용하지 않은 서버에서 온 요청이다")
    values = modal_values(interaction)
    when = _check_submission(values, cfg)
    user = _user(interaction)
    mapping, source = load_reviewer_map(cfg, s3_client)
    identity, allowed = resolve_identity(user, mapping, source, cfg)
    if not allowed:
        raise PermissionError("검토자 대응표에 없는 계정")
    period = parse_period(interaction["data"]["custom_id"][len(MODAL_PREFIX):])
    reviewer = identity["mapped_person"] or user.get("global_name") or user.get("username") or user.get("id")
    discord = {
        "application_id": interaction.get("application_id"),
        "interaction_id": interaction.get("id"),
        "user_id": user.get("id"),
        "username": user.get("username"),
        "global_name": user.get("global_name"),
        "guild_id": interaction.get("guild_id"),
        "channel_id": interaction.get("channel_id") or (interaction.get("channel") or {}).get("id"),
        "signature_timestamp": ts,
        "signature_time": iso(datetime.fromtimestamp(ts, timezone.utc)),
        "signature_ed25519": job.get("signature"),
        "public_key_sha256": public_key_fingerprint(cfg.discord_public_key),
        "raw_body_sha256": hashlib.sha256(raw).hexdigest(),
        "raw_body_base64": job["raw_body_b64"],
        "raw_body_note": "Discord 가 서명한 요청 원문. 안의 상호작용 토큰은 15분 뒤 만료된다. "
                         "검증: Ed25519(공개 키, 서명, signature_timestamp 문자열 + 원문)",
        "signature_verified_at": iso(datetime.fromtimestamp(now_ts, timezone.utc)),
        "provenance": "discord_signed",
        "trust": "B",
    }
    entered = {"text": values.get(FIELD_TIME), "timezone": cfg.review_timezone, "parsed": iso(when),
               "provenance": "human", "trust": "D"}
    return review_create(store, account, reviewer, values.get(FIELD_OPINION),
                         actions=parse_lines(values.get(FIELD_ACTIONS)),
                         transition_notes=parse_notes(values.get(FIELD_NOTES)),
                         period_end=iso(period) if period else None,
                         cadence_days=cfg.review_cadence_days,
                         invoked_by={"channel": "discord_interaction", "interaction_id": interaction.get("id")},
                         now=datetime.fromtimestamp(now_ts, timezone.utc),
                         review_id="discord-%s" % interaction.get("id"),
                         entered_review_time=entered, reviewer_identity=identity, discord=discord)


def review_create(*args, **kwargs):
    from .review import create_record
    return create_record(*args, **kwargs)


def result_text(record, stored):
    head = "이미 저장된 검토 기록입니다." if stored.get("duplicate") else "검토 기록을 저장했습니다."
    return "%s\n키: %s\nSHA-256: %s\n검토한 실행 문서 %d개" % (
        head, stored["key"], record["integrity"]["content_sha256"], len(record.get("reviewed_runs", [])))


def finish_async(job, cfg, store, account, s3_client=None, now=None):
    """비동기 호출 쪽: 기록을 남기고 Discord 의 '생각 중' 응답을 결과로 바꾼다."""
    raw = json.loads(base64.b64decode(job["raw_body_b64"]).decode("utf-8"))
    try:
        record, stored = record_submission(job, cfg, store, account, s3_client=s3_client, now=now)
        text, result = result_text(record, stored), {"review_key": stored["key"],
                                                    "content_sha256": record["integrity"]["content_sha256"]}
    except (SignatureError, PermissionError, ValueError) as e:
        text, result = "검토 기록을 저장하지 못했습니다: %s" % e, {"error": str(e)}
    try:
        HTTP("PATCH", "%s/webhooks/%s/%s/messages/@original" % (API, raw.get("application_id"), raw.get("token")),
             {"content": text[:1900]})
    except Exception as e:
        print("Discord 응답 갱신 실패: %s" % e)
    return result


# ---------------------------------------------------------------- 검토 요청 메시지
def review_request_message(bundle, with_button):
    from .notify import review_bundle_payload
    payload = review_bundle_payload(bundle)
    if with_button:
        end = datetime.strptime(bundle["period"]["end"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        payload["components"] = [{"type": 1, "components": [{
            "type": 2, "style": 1, "label": "검토 기록 입력", "custom_id": OPEN_PREFIX + period_token(end)}]}]
    return payload


def post_review_request(cfg, bundle):
    """봇 토큰과 채널이 있으면 버튼 달린 메시지, 없으면 웹후크로 알림만."""
    from .notify import send_discord
    if cfg.discord_bot_token and cfg.discord_review_channel_id:
        try:
            return HTTP("POST", "%s/channels/%s/messages" % (API, cfg.discord_review_channel_id),
                        review_request_message(bundle, True), bot_token=cfg.discord_bot_token)
        except Exception as e:
            print("Discord 검토 요청 전송 실패: %s" % e)
            return None
    payload = review_request_message(bundle, False)
    if cfg.discord_public_key:
        payload["embeds"][0]["description"] += "\n/%s 명령으로 검토 기록을 입력하세요." % COMMAND_NAME
    return send_discord(cfg.discord_webhook_url, payload)


# ---------------------------------------------------------------- 명령 등록 (한 번만, 사람이 실행)
def register_command(application_id, guild_id, bot_token):
    body = [{"name": COMMAND_NAME, "description": "IAM 점검 주간 검토 기록 입력", "type": 1}]
    return HTTP("PUT", "%s/applications/%s/guilds/%s/commands" % (API, application_id, guild_id), body,
                bot_token=bot_token)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] != ["register"]:
        print("사용법: DISCORD_APPLICATION_ID=... DISCORD_GUILD_ID=... DISCORD_BOT_TOKEN=... "
              "python -m iamcheck.discord register")
        return 2
    status, _ = register_command(os.environ["DISCORD_APPLICATION_ID"], os.environ["DISCORD_GUILD_ID"],
                                 os.environ["DISCORD_BOT_TOKEN"])
    print("명령 등록 응답: %s" % status)
    return 0


if __name__ == "__main__":
    sys.exit(main())
