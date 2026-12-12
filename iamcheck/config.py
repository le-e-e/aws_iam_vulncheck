"""환경변수 기반 설정.

판정 기준값, 검토 주기, 증적 버킷 같은 값은 코드에 박지 않고 여기서 읽는다.
기준값을 바꾸면 실행 JSON의 rule.thresholds 에 그대로 기록되므로,
어떤 기준으로 판정했는지가 증적에 함께 남는다.
"""
import os
from dataclasses import dataclass, field, asdict
from typing import List


def _int(name, default):
    value = os.environ.get(name)
    return int(value) if value not in (None, "") else default


def _list(name, default):
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        return list(default)
    return [v.strip() for v in value.split(",") if v.strip()]


def _bool(name, default):
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "y")


@dataclass
class Config:
    # 알림
    discord_webhook_url: str = ""
    recipient_email: str = ""
    sender_email: str = ""
    ses_region: str = "ap-northeast-2"

    # Discord 검토 입력 (버튼·모달). 공개 키로 모든 요청의 Ed25519 서명을 확인한다.
    discord_application_id: str = ""
    discord_public_key: str = ""                  # 애플리케이션 공개 키 (hex). 비밀이 아니다.
    discord_bot_token: str = ""                   # 버튼 달린 검토 요청 메시지를 보낼 때만 필요 (비밀)
    discord_review_channel_id: str = ""
    discord_guild_id: str = ""                    # 설정하면 이 서버(길드)에서 온 요청만 받는다
    discord_max_skew_seconds: int = 300           # 서명 시각 허용 오차
    discord_async: bool = True                    # 모달 제출을 비동기로 기록 (3초 응답 제한 대비)
    review_timezone: str = "Asia/Seoul"           # 폼에 입력한 검토 일시의 시간대
    reviewer_map_json: str = ""                   # Discord 사용자 ID → 사람·IAM 주체 대응표 (JSON 문자열)
    reviewer_map_bucket: str = ""                 # 또는 S3 객체 (증적 접두어 밖, 도구는 읽기만)
    reviewer_map_key: str = ""
    require_reviewer_mapping: bool = False        # 대응표에 없는 사용자의 입력을 거절

    # 증적 저장 (S3 Object Lock 버킷은 미리 만들어 두어야 한다. 도구는 버킷을 만들지 않는다.)
    evidence_bucket: str = ""
    evidence_prefix: str = "isms-p-evidence"
    object_lock_mode: str = "COMPLIANCE"          # COMPLIANCE 또는 GOVERNANCE
    object_lock_retention_days: int = 1095        # 3년
    local_evidence_dir: str = "/tmp/isms-p-evidence"  # 버킷이 없을 때(로컬 테스트) 저장 위치

    # 리전
    home_region: str = "ap-northeast-2"
    iam_event_region: str = "us-east-1"           # IAM·STS 전역 이벤트가 기록되는 리전
    extra_lookup_regions: List[str] = field(default_factory=list)
    access_analyzer_regions: List[str] = field(default_factory=list)

    # 검토·재검증
    review_cadence_days: int = 7                  # 사람 검토 주기 (주 1회 기본)
    lookback_days: int = 90                       # CloudTrail 이벤트 기록(LookupEvents) 최대 90일
    event_window_hours: int = 24                  # 일일 이벤트 수집 범위 (직전 실행 이후가 없으면 이 값)
    max_lookup_pages: int = 20                    # 이벤트 이름 하나당 최대 페이지 (페이지당 50건)
    max_remediation_lookups: int = 30             # 실패→통과 1회 실행당 CloudTrail 조회 상한

    # 판정 기준값 (ISMS-P 는 수치를 정하지 않으므로 내부 정책 값이다)
    key_unused_days: int = 30
    key_rotation_days: int = 90
    principal_inactive_days: int = 90
    password_max_age_days: int = 90
    password_reuse_min: int = 1
    unused_service_days: int = 90
    max_last_accessed_principals: int = 50
    last_accessed_poll_seconds: int = 20
    required_tag_keys: List[str] = field(default_factory=list)   # 비우면 "태그 1개 이상"
    allowed_external_accounts: List[str] = field(default_factory=list)

    @classmethod
    def from_env(cls):
        home = os.environ.get("HOME_REGION") or os.environ.get("AWS_REGION") or "ap-northeast-2"
        return cls(
            discord_webhook_url=os.environ.get("DISCORD_WEBHOOK_URL", ""),
            recipient_email=os.environ.get("RECIPIENT_EMAIL", ""),
            sender_email=os.environ.get("SENDER_EMAIL", ""),
            ses_region=os.environ.get("SES_REGION", "ap-northeast-2"),
            discord_application_id=os.environ.get("DISCORD_APPLICATION_ID", ""),
            discord_public_key=os.environ.get("DISCORD_PUBLIC_KEY", ""),
            discord_bot_token=os.environ.get("DISCORD_BOT_TOKEN", ""),
            discord_review_channel_id=os.environ.get("DISCORD_REVIEW_CHANNEL_ID", ""),
            discord_guild_id=os.environ.get("DISCORD_GUILD_ID", ""),
            discord_max_skew_seconds=_int("DISCORD_MAX_SKEW_SECONDS", 300),
            discord_async=_bool("DISCORD_ASYNC", True),
            review_timezone=os.environ.get("REVIEW_TIMEZONE", "Asia/Seoul"),
            reviewer_map_json=os.environ.get("REVIEWER_MAP_JSON", ""),
            reviewer_map_bucket=os.environ.get("REVIEWER_MAP_BUCKET", ""),
            reviewer_map_key=os.environ.get("REVIEWER_MAP_KEY", ""),
            require_reviewer_mapping=_bool("REQUIRE_REVIEWER_MAPPING", False),
            evidence_bucket=os.environ.get("EVIDENCE_BUCKET", ""),
            evidence_prefix=os.environ.get("EVIDENCE_PREFIX", "isms-p-evidence"),
            object_lock_mode=os.environ.get("OBJECT_LOCK_MODE", "COMPLIANCE"),
            object_lock_retention_days=_int("OBJECT_LOCK_RETENTION_DAYS", 1095),
            local_evidence_dir=os.environ.get("LOCAL_EVIDENCE_DIR", "/tmp/isms-p-evidence"),
            home_region=home,
            iam_event_region=os.environ.get("IAM_EVENT_REGION", "us-east-1"),
            extra_lookup_regions=_list("EXTRA_LOOKUP_REGIONS", []),
            access_analyzer_regions=_list("ACCESS_ANALYZER_REGIONS", [home]),
            review_cadence_days=_int("REVIEW_CADENCE_DAYS", 7),
            lookback_days=min(_int("LOOKBACK_DAYS", 90), 90),
            event_window_hours=_int("EVENT_WINDOW_HOURS", 24),
            max_lookup_pages=_int("MAX_LOOKUP_PAGES", 20),
            max_remediation_lookups=_int("MAX_REMEDIATION_LOOKUPS", 30),
            key_unused_days=_int("KEY_UNUSED_DAYS", 30),
            key_rotation_days=_int("KEY_ROTATION_DAYS", 90),
            principal_inactive_days=_int("PRINCIPAL_INACTIVE_DAYS", 90),
            password_max_age_days=_int("PASSWORD_MAX_AGE_DAYS", 90),
            password_reuse_min=_int("PASSWORD_REUSE_MIN", 1),
            unused_service_days=_int("UNUSED_SERVICE_DAYS", 90),
            max_last_accessed_principals=_int("MAX_LAST_ACCESSED_PRINCIPALS", 50),
            last_accessed_poll_seconds=_int("LAST_ACCESSED_POLL_SECONDS", 20),
            required_tag_keys=_list("REQUIRED_TAG_KEYS", []),
            allowed_external_accounts=_list("ALLOWED_EXTERNAL_ACCOUNTS", []),
        )

    def lookup_regions(self):
        regions = [self.iam_event_region]
        for r in [self.home_region] + list(self.extra_lookup_regions):
            if r and r not in regions:
                regions.append(r)
        return regions

    def public_dict(self):
        """증적 JSON 에 남길 설정 (웹훅 URL·메일 주소 같은 비밀·개인정보는 뺀다)."""
        d = asdict(self)
        for k in ("discord_webhook_url", "recipient_email", "sender_email", "local_evidence_dir",
                  "discord_bot_token", "reviewer_map_json"):
            d.pop(k, None)
        return d
