"""통제·점검 정의 레지스트리 (단일 원천).

점검 실행기, 증적 JSON, Discord/메일 알림, 보고서가 모두 여기를 읽는다.
통제 번호와 이름은 ISMS-P 인증기준(고시 별표 7, 안내서 2023.11) 기준이다.
'criterion' 은 원문이 아니라 요지다. 심사 대응 문서에는 안내서 원문을 인용한다.

충족 수준
- 완전 충족: 그 통제의 기술적 확인사항(AWS 계정 범위)을 API 결과만으로 판정
- 부분 충족: 기술적 확인사항 일부만 판정, 나머지는 절차·문서·다른 서비스 설정
- 증적 보조: 판정은 하지 않거나 참고 판정만 하고, 심사 증적의 일부로 쓴다

등급
- 위험: 실패하면 그 통제의 기술적 요구를 어긴 것으로 본다
- 권고: 개선 권고 (통제 위반으로 단정하지 않는다)
- 정보: 판정 없이 증적만 수집한다
"""

REGISTRY_VERSION = "2026.12-1"

COVERAGE = ("완전 충족", "부분 충족", "증적 보조")

# ---------------------------------------------------------------------------
# 통제
# ---------------------------------------------------------------------------
CONTROLS = {
    "1.2.1": {
        "name": "정보자산 식별",
        "criterion": "정보자산 분류기준을 정하고 자산을 식별해 목록으로 관리한다.",
        "coverage": "증적 보조",
        "manual_scope": ["자산 분류기준과 전체 자산 목록(IAM 밖 자산 포함)"],
    },
    "2.1.3": {
        "name": "정보자산 관리",
        "criterion": "자산별 책임자·관리자를 정하고 취급 절차를 운영한다.",
        "coverage": "증적 보조",
        "manual_scope": ["자산 취급 절차서, 책임자 지정 근거"],
    },
    "2.2.1": {
        "name": "주요 직무자 지정 및 관리",
        "criterion": "주요 직무 기준을 정하고 주요 직무자를 최소화해 목록으로 관리한다.",
        "coverage": "증적 보조",
        "manual_scope": ["공식 주요 직무자 지정 목록과 대조", "지정·해제 절차"],
    },
    "2.2.2": {
        "name": "직무 분리",
        "criterion": "권한 오남용을 막도록 직무를 분리하고, 어려우면 보완통제를 둔다.",
        "coverage": "증적 보조",
        "manual_scope": ["직무 분리 기준서", "분리가 어려운 경우의 보완통제 기록"],
    },
    "2.2.5": {
        "name": "퇴직 및 직무변경 관리",
        "criterion": "퇴직·직무변경 때 계정과 접근권한을 지체 없이 회수·조정한다.",
        "coverage": "증적 보조",
        "manual_scope": ["인사 퇴직·전보 목록과 계정 대조", "회수 처리 기록"],
    },
    "2.3.4": {
        "name": "외부자 계약 변경 및 만료 시 보안",
        "criterion": "외부자 계약 변경·만료 때 계정·권한을 회수하고 자산을 반납받는다.",
        "coverage": "증적 보조",
        "manual_scope": ["외부자 계약 기간과 신뢰 계정 대조", "회수 확인서"],
    },
    "2.5.1": {
        "name": "사용자 계정 관리",
        "criterion": "계정·권한 등록·변경·삭제 절차를 두고 업무에 필요한 최소 권한만 준다.",
        "coverage": "부분 충족",
        "manual_scope": ["계정 신청·승인 기록", "권한이 업무에 필요한지에 대한 판단"],
    },
    "2.5.2": {
        "name": "사용자 식별",
        "criterion": "사용자별로 유일한 식별자를 쓰고, 공용 계정은 타당성 검토·승인 후 쓴다.",
        "coverage": "부분 충족",
        "manual_scope": ["공용 계정 사용 승인 기록 (이름·패턴으로 추정만 가능)"],
    },
    "2.5.3": {
        "name": "사용자 인증",
        "criterion": "안전한 인증 절차를 쓰고, 필요하면 MFA 같은 강화된 인증을 적용한다.",
        "coverage": "부분 충족",
        "manual_scope": ["로그인 실패 횟수 제한 (IAM 콘솔에 잠금 기능 없음, SSO·IdP 쪽 설정)"],
    },
    "2.5.4": {
        "name": "비밀번호 관리",
        "criterion": "비밀번호 작성규칙과 변경·재사용 제한 등 관리 절차를 정하고 이행한다.",
        "coverage": "완전 충족",
        "manual_scope": ["내부 비밀번호 정책 문서 (판정 기준값의 근거)"],
    },
    "2.5.5": {
        "name": "특수 계정 및 권한 관리",
        "criterion": "관리자 등 특수 권한은 최소 인원에게만 주고 별도 목록으로 통제한다.",
        "coverage": "부분 충족",
        "manual_scope": ["특수 권한 부여 승인 기록", "외부자 특수 권한 회수 시점"],
    },
    "2.5.6": {
        "name": "접근권한 검토",
        "criterion": "계정·권한의 생성·변경·삭제 이력을 남기고 주기적으로 검토·조치한다.",
        "coverage": "부분 충족",
        "manual_scope": ["정기 검토를 실제로 했다는 기록 (이 도구의 주간 검토 기록으로 일부 대체)",
                         "90일 넘는 이력은 S3 트레일 로그 보존 설정"],
    },
    "2.6.2": {
        "name": "정보시스템 접근",
        "criterion": "정보시스템에 접근할 수 있는 사용자·위치·수단을 정하고 통제한다.",
        "coverage": "증적 보조",
        "manual_scope": ["접근 허용 위치·수단 정의서", "네트워크 계층 통제(보안그룹·VPN 등)"],
    },
    "2.6.6": {
        "name": "원격접근 통제",
        "criterion": "원격 접근은 원칙적으로 막고, 불가피하면 승인·범위 제한·강화된 인증을 적용한다.",
        "coverage": "증적 보조",
        "manual_scope": ["원격 접근 승인 기록", "접속 단말 지정"],
    },
    "2.7.2": {
        "name": "암호키 관리",
        "criterion": "암호키 생성·보관·파기 절차를 두고 키 접근 권한을 최소화한다.",
        "coverage": "증적 보조",
        "manual_scope": ["키 생명주기 절차서", "KMS 키 정책(리소스 정책)은 이 도구 범위 밖"],
    },
    "2.9.4": {
        "name": "로그 및 접속기록 관리",
        "criterion": "로그 유형·보존기간을 정하고 위변조되지 않게 안전하게 보존한다.",
        "coverage": "부분 충족",
        "manual_scope": ["보존기간 (S3 수명주기·Object Lock 설정, IAM 범위 밖)", "로그 관리 절차서"],
    },
    "2.9.5": {
        "name": "로그 및 접속기록 점검",
        "criterion": "로그와 접속기록을 정기적으로 점검하고 이상 징후에 대응한다.",
        "coverage": "증적 보조",
        "manual_scope": ["사람이 점검 결과를 검토했다는 기록 (주간 검토 기록으로 연결)"],
    },
    "2.10.2": {
        "name": "클라우드 보안",
        "criterion": "클라우드 책임 분담을 정하고 관리자 접근·보안 설정 보호대책을 적용한다.",
        "coverage": "부분 충족",
        "manual_scope": ["사업자와의 책임 분담 계약", "클라우드 위험평가"],
    },
    "2.11.2": {
        "name": "취약점 점검 및 조치",
        "criterion": "정기적으로 취약점을 점검하고 결과를 조치·보고한다.",
        "coverage": "증적 보조",
        "manual_scope": ["점검 계획서", "조치 결과 보고 체계"],
    },
    "2.11.3": {
        "name": "이상행위 분석 및 모니터링",
        "criterion": "침해 시도 등 이상행위를 탐지·분석하고 모니터링한다.",
        "coverage": "증적 보조",
        "manual_scope": ["실시간 모니터링 체계 전체 (이 도구는 일 단위 IAM·STS 이벤트만 본다)"],
    },
}

# ISMS-P 101개 중 위 20개를 뺀 나머지는 '자동 점검 범위 밖'이다 (docs/ISMS-P_mapping.md 참고).

# ---------------------------------------------------------------------------
# 점검
# ---------------------------------------------------------------------------
# sources: 판정에 쓰는 원천. reverify: 감사인이 도구 없이 같은 사실을 확인하는 방법.
# remediation_events: 실패→통과로 바뀌었을 때 조치를 뒷받침하는 CloudTrail 이벤트 이름.
CHECKS = {
    "IAM-01": {
        "title": "루트 계정 액세스 키 존재",
        "controls": ["2.5.5", "2.5.2"],
        "grade": "위험",
        "immediate_alert": True,
        "legacy": "[1]",
        "sources": ["iam:GetAccountSummary (AccountAccessKeysPresent)", "자격 증명 보고서 <root_account> 행"],
        "rule": "AccountAccessKeysPresent 가 0 이고 보고서 루트 행의 access_key_1/2_active 가 false 면 양호",
        "reverify": "IAM 콘솔 > 보안 자격 증명(루트) 또는 `aws iam get-account-summary`",
        "remediation_events": ["DeleteAccessKey", "UpdateAccessKey"],
    },
    "IAM-02": {
        "title": "루트 계정 사용",
        "controls": ["2.5.2", "2.5.5", "2.9.5"],
        "grade": "위험",
        "immediate_alert": False,
        "legacy": "[2]",
        "sources": ["자격 증명 보고서 <root_account> 행 (password_last_used, access_key_N_last_used_date)",
                    "CloudTrail LookupEvents Username=root (조회 기간 전체, 페이지 끝까지)"],
        "rule": "조회 기간(기본 90일) 안에 루트 로그인·키 사용이 없으면 양호. 이벤트가 있으면 eventID 목록을 증적으로 남긴다",
        "reverify": "CloudTrail 이벤트 기록에서 사용자 이름 root 로 필터, 또는 S3 트레일 로그에서 userIdentity.type=Root",
        "remediation_events": [],
    },
    "IAM-03": {
        "title": "루트 계정 MFA",
        "controls": ["2.5.3", "2.5.5"],
        "grade": "위험",
        "immediate_alert": True,
        "legacy": None,
        "sources": ["iam:GetAccountSummary (AccountMFAEnabled)", "자격 증명 보고서 <root_account> mfa_active"],
        "rule": "AccountMFAEnabled=1 이면 양호",
        "reverify": "IAM 콘솔 > 대시보드 보안 권장 사항, 또는 `aws iam get-account-summary`",
        "remediation_events": ["EnableMFADevice", "CreateVirtualMFADevice"],
    },
    "IAM-04": {
        "title": "콘솔 사용자 MFA",
        "controls": ["2.5.3", "2.10.2", "2.6.6"],
        "grade": "위험",
        "immediate_alert": False,
        "legacy": "[10]",
        "sources": ["자격 증명 보고서 (password_enabled, mfa_active)"],
        "rule": "콘솔 비밀번호가 있는 모든 사용자의 mfa_active 가 true 면 양호",
        "reverify": "IAM 콘솔 > 사용자 목록의 MFA 열, 또는 자격 증명 보고서 다운로드",
        "remediation_events": ["EnableMFADevice", "DeleteLoginProfile", "DeleteUser"],
    },
    "IAM-05": {
        "title": "장기 미사용 액세스 키",
        "controls": ["2.5.6", "2.2.5"],
        "grade": "위험",
        "immediate_alert": False,
        "legacy": "[3]",
        "sources": ["자격 증명 보고서 (access_key_N_active, last_used_date, last_rotated)"],
        "rule": "활성 키 중 마지막 사용(없으면 발급일)이 key_unused_days 를 넘은 키가 없으면 양호",
        "reverify": "IAM 콘솔 > 사용자 > 보안 자격 증명의 '마지막 사용', 또는 `aws iam get-access-key-last-used`",
        "remediation_events": ["DeleteAccessKey", "UpdateAccessKey", "DeleteUser"],
    },
    "IAM-06": {
        "title": "액세스 키 교체 주기",
        "controls": ["2.5.4", "2.10.2"],
        "grade": "위험",
        "immediate_alert": False,
        "legacy": "[4]",
        "sources": ["자격 증명 보고서 (access_key_N_last_rotated)"],
        "rule": "활성 키의 발급(교체) 후 경과일이 key_rotation_days 이하이면 양호",
        "reverify": "자격 증명 보고서의 access_key_N_last_rotated 열",
        "remediation_events": ["CreateAccessKey", "DeleteAccessKey", "UpdateAccessKey", "DeleteUser"],
    },
    "IAM-07": {
        "title": "사용자 직접 정책 연결",
        "controls": ["2.5.1"],
        "grade": "위험",
        "immediate_alert": False,
        "legacy": "[5]",
        "sources": ["iam:GetAccountAuthorizationDetails (UserPolicyList, AttachedManagedPolicies)"],
        "rule": "사용자에게 직접 연결된 관리형·인라인 정책이 없으면 양호 (그룹·역할로 부여)",
        "reverify": "IAM 콘솔 > 사용자 > 권한 탭에서 '직접 연결됨' 정책",
        "remediation_events": ["DetachUserPolicy", "DeleteUserPolicy", "DeleteUser"],
    },
    "IAM-08": {
        "title": "계정 비밀번호 정책",
        "controls": ["2.5.4"],
        "grade": "위험",
        "immediate_alert": False,
        "legacy": "[6]",
        "sources": ["iam:GetAccountPasswordPolicy", "자격 증명 보고서 (password_last_changed)"],
        "rule": ("복잡도(2종 10자 이상 또는 3종 8자 이상), 최대 사용기간 password_max_age_days 이하, "
                 "재사용 제한 password_reuse_min 이상, 콘솔 사용자의 비밀번호 변경 경과일이 기준 이하"),
        "reverify": "IAM 콘솔 > 계정 설정 > 비밀번호 정책, 또는 `aws iam get-account-password-policy`",
        "remediation_events": ["UpdateAccountPasswordPolicy", "UpdateLoginProfile", "ChangePassword"],
    },
    "IAM-09": {
        "title": "장기 미사용 사용자·역할",
        "controls": ["2.5.6", "2.2.5", "2.5.1"],
        "grade": "위험",
        "immediate_alert": False,
        "legacy": "[7], [11] 통합",
        "sources": ["자격 증명 보고서 (password_last_used, access_key_N_last_used_date, user_creation_time)",
                    "iam:GetAccountAuthorizationDetails (RoleDetailList.RoleLastUsed)"],
        "rule": "마지막 활동(없으면 생성일) 후 principal_inactive_days 를 넘은 사용자·역할이 없으면 양호 (서비스 연결 역할 제외)",
        "reverify": "IAM 콘솔 > 사용자·역할 목록의 '마지막 활동' 열",
        "remediation_events": ["DeleteUser", "DeleteRole", "DeleteLoginProfile", "DeleteAccessKey"],
    },
    "IAM-10": {
        "title": "장기 자격 증명(액세스 키)으로 호출하는 사용자",
        "controls": ["2.10.2", "2.6.6"],
        "grade": "권고",
        "immediate_alert": False,
        "legacy": "[8] 재작성",
        "sources": ["자격 증명 보고서 (access_key_N_active, last_used_date, last_used_service)"],
        "rule": "조회 기간 안에 IAM 사용자 액세스 키가 쓰인 기록이 없으면 양호 (역할·임시 자격 증명 사용 권고)",
        "reverify": "자격 증명 보고서의 access_key_N_last_used_date / last_used_service",
        "remediation_events": ["DeleteAccessKey", "UpdateAccessKey", "DeleteUser"],
    },
    "IAM-11": {
        "title": "IAM 주체 소유자 태그",
        "controls": ["1.2.1", "2.1.3", "2.5.2"],
        "grade": "권고",
        "immediate_alert": False,
        "legacy": "[9]",
        "sources": ["iam:GetAccountAuthorizationDetails (UserDetailList.Tags, RoleDetailList.Tags)"],
        "rule": "모든 사용자(와 서비스 연결 역할이 아닌 역할)에 필수 태그(REQUIRED_TAG_KEYS, 비우면 태그 1개 이상)가 있으면 양호",
        "reverify": "IAM 콘솔 > 사용자·역할 > 태그 탭",
        "remediation_events": ["TagUser", "TagRole", "DeleteUser", "DeleteRole"],
    },
    "IAM-12": {
        "title": "관리자급·과도한 권한 보유 주체",
        "controls": ["2.5.1", "2.5.5", "2.10.2", "2.2.1"],
        "grade": "위험",
        "immediate_alert": False,
        "legacy": "[12]",
        "sources": ["iam:GetAccountAuthorizationDetails (사용자·그룹·역할 정책과 기본 버전 문서)"],
        "rule": ("Action '*'(Resource '*'), 'iam:*', Resource '*' 에 대한 iam:PassRole 을 가진 사용자·역할을 특수권한자 목록으로 남긴다 "
                 "(2.2.1 주요 직무자 목록과 대조하는 증적). 이 가운데 조건 없이 그런 권한을 가진 IAM 사용자(장기 자격 증명)가 없으면 양호. "
                 "역할은 목록에만 올리고 판정에서 뺀다"),
        "reverify": "IAM 콘솔 > 정책 > 해당 정책 > 연결된 엔터티, 정책 JSON",
        "remediation_events": ["DetachUserPolicy", "DetachRolePolicy", "DetachGroupPolicy", "DeleteUserPolicy",
                               "DeleteRolePolicy", "DeleteGroupPolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion",
                               "RemoveUserFromGroup", "DeleteUser", "DeleteRole"],
    },
    # ----- 빈 곳을 채우는 새 점검 -----
    "IAM-13": {
        "title": "CloudTrail 트레일 구성",
        "controls": ["2.9.4"],
        "grade": "위험",
        "immediate_alert": True,
        "legacy": None,
        "sources": ["cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors"],
        "rule": ("로깅 중(IsLogging)이고 멀티 리전·전역 서비스 이벤트 포함·로그 파일 무결성 검증이 켜진 트레일이 하나 이상 있고, "
                 "그 트레일이 관리 이벤트를 읽기·쓰기 모두(All) 기록하면 양호"),
        "reverify": "CloudTrail 콘솔 > 추적, 또는 `aws cloudtrail describe-trails` / `get-trail-status`",
        "remediation_events": ["CreateTrail", "UpdateTrail", "StartLogging", "PutEventSelectors"],
    },
    "IAM-14": {
        "title": "MFA 강제 정책 조건",
        "controls": ["2.5.3", "2.6.6", "2.6.2"],
        "grade": "권고",
        "immediate_alert": False,
        "legacy": None,
        "sources": ["iam:GetAccountAuthorizationDetails (정책 문서의 aws:MultiFactorAuthPresent / MultiFactorAuthAge 조건)"],
        "rule": "콘솔 비밀번호가 있는 사용자 모두에게 MFA 조건이 들어간 정책(사용자·그룹)이 적용돼 있으면 양호",
        "reverify": "사용자의 그룹·정책 JSON 에서 Condition 의 aws:MultiFactorAuthPresent 키",
        "remediation_events": ["AttachUserPolicy", "AttachGroupPolicy", "PutUserPolicy", "PutGroupPolicy",
                               "AddUserToGroup", "DeleteLoginProfile", "DeleteUser"],
    },
    "IAM-15": {
        "title": "특수권한자 접속 위치 제한 조건",
        "controls": ["2.6.2", "2.6.6"],
        "grade": "권고",
        "immediate_alert": False,
        "legacy": None,
        "sources": ["iam:GetAccountAuthorizationDetails (aws:SourceIp, aws:SourceVpc, aws:SourceVpce 조건)"],
        "rule": "관리자급 IAM 사용자 모두에게 접속 위치 제한 조건이 붙은 정책이 있으면 양호 (역할과 네트워크 계층 통제는 범위 밖)",
        "reverify": "정책 JSON 의 Condition 에서 aws:SourceIp / aws:SourceVpc / aws:SourceVpce",
        "remediation_events": ["PutUserPolicy", "PutGroupPolicy", "PutRolePolicy", "AttachUserPolicy",
                               "AttachGroupPolicy", "AttachRolePolicy", "CreatePolicyVersion"],
    },
    "IAM-16": {
        "title": "IAM 권한 변경 이력 수집",
        "controls": ["2.5.6", "2.9.5"],
        "grade": "정보",
        "immediate_alert": False,
        "legacy": None,
        "sources": ["CloudTrail LookupEvents (us-east-1, IAM 쓰기 이벤트 이름별, 직전 실행 이후)"],
        "rule": "판정하지 않는다. 직전 실행 이후의 계정·권한 변경 이벤트 eventID 목록을 증적으로 남긴다",
        "reverify": "CloudTrail 이벤트 기록(us-east-1)에서 이벤트 이름·eventID 로 검색",
        "remediation_events": [],
    },
    "IAM-17": {
        "title": "미사용 서비스 권한 (서비스별 마지막 접근)",
        "controls": ["2.5.6", "2.5.1"],
        "grade": "권고",
        "immediate_alert": False,
        "legacy": None,
        "sources": ["iam:GenerateServiceLastAccessedDetails", "iam:GetServiceLastAccessedDetails"],
        "rule": "허용된 서비스 중 unused_service_days 동안 접근하지 않은 서비스가 있는 주체가 없으면 양호",
        "reverify": "IAM 콘솔 > 사용자·역할 > 마지막 액세스 탭",
        "remediation_events": ["DetachUserPolicy", "DetachRolePolicy", "PutUserPolicy", "PutRolePolicy",
                               "CreatePolicyVersion", "DeleteUser", "DeleteRole"],
    },
    "IAM-18": {
        "title": "외부 계정 신뢰·외부 접근",
        "controls": ["2.3.4"],
        "grade": "위험",
        "immediate_alert": False,
        "legacy": None,
        "sources": ["iam:GetAccountAuthorizationDetails (RoleDetailList.AssumeRolePolicyDocument)",
                    "access-analyzer:ListAnalyzers", "access-analyzer:ListFindings (ACTIVE)"],
        "rule": ("허용 목록(ALLOWED_EXTERNAL_ACCOUNTS)에 없는 외부 계정이나 '*' 를 믿는 역할이 없고, "
                 "외부 접근 분석기가 있으며 활성 결과가 없으면 양호"),
        "reverify": "IAM Access Analyzer 콘솔 > 결과, 역할 > 신뢰 관계 탭",
        "remediation_events": ["UpdateAssumeRolePolicy", "DeleteRole", "CreateAnalyzer", "ArchiveFindings"],
    },
    "IAM-19": {
        "title": "직무 분리 위반 조합 (IAM 관리 + 로그 변조)",
        "controls": ["2.2.2", "2.9.4"],
        "grade": "권고",
        "immediate_alert": False,
        "legacy": None,
        "sources": ["iam:GetAccountAuthorizationDetails"],
        "rule": ("IAM 권한 관리(iam:Put*/Attach*/Create*Policy* 등)와 로그 중지·삭제(cloudtrail:StopLogging, "
                 "DeleteTrail, UpdateTrail, PutEventSelectors)를 함께 가진 주체가 없으면 양호"),
        "reverify": "해당 주체의 정책 JSON",
        "remediation_events": ["DetachUserPolicy", "DetachRolePolicy", "DetachGroupPolicy", "PutUserPolicy",
                               "PutRolePolicy", "PutGroupPolicy", "RemoveUserFromGroup", "CreatePolicyVersion"],
    },
    "IAM-20": {
        "title": "주의 IAM·STS·CloudTrail 이벤트",
        "controls": ["2.11.3", "2.9.5", "2.5.3"],
        "grade": "위험",
        "immediate_alert": True,
        "legacy": None,
        "sources": ["CloudTrail LookupEvents (us-east-1 과 HOME/EXTRA 리전, 직전 실행 이후)"],
        "rule": ("루트 ConsoleLogin, ConsoleLogin 실패, MFA 해제·삭제, 트레일 중지·삭제가 없으면 양호. "
                 "액세스 키·로그인 프로필 생성, 외부 페더레이션 토큰은 참고 이벤트로 남긴다"),
        "reverify": "CloudTrail 이벤트 기록에서 eventID 로 검색",
        "remediation_events": [],
    },
    "IAM-21": {
        "title": "KMS 키 관리 권한 보유자",
        "controls": ["2.7.2"],
        "grade": "정보",
        "immediate_alert": False,
        "legacy": None,
        "sources": ["iam:GetAccountAuthorizationDetails"],
        "rule": ("판정하지 않는다. kms:ScheduleKeyDeletion, DisableKey, PutKeyPolicy, CreateGrant 등 키 관리 작업을 "
                 "신원 정책으로 가진 주체 목록을 남긴다 (KMS 키 정책 쪽 권한은 범위 밖)"),
        "reverify": "KMS 콘솔 > 키 > 키 정책, IAM 정책 시뮬레이터",
        "remediation_events": [],
    },
    "IAM-22": {
        "title": "점검 실행 기록과 조치 확인",
        "controls": ["2.11.2"],
        "grade": "정보",
        "immediate_alert": False,
        "legacy": "도구 전체",
        "sources": ["이 실행의 증적 JSON", "직전 실행 JSON 과의 비교(실패→통과)"],
        "rule": "판정하지 않는다. 이번 실행이 있었다는 사실과 실패→통과 비교 결과를 남긴다",
        "reverify": "S3 증적 버킷의 실행 JSON 과 해시, Object Lock 보존 설정",
        "remediation_events": [],
    },
}

# 관리 권한 판정에 쓰는 작업 목록
IAM_ADMIN_ACTIONS = [
    "iam:PutUserPolicy", "iam:PutGroupPolicy", "iam:PutRolePolicy",
    "iam:AttachUserPolicy", "iam:AttachGroupPolicy", "iam:AttachRolePolicy",
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:UpdateAssumeRolePolicy",
    "iam:CreateUser", "iam:CreateAccessKey", "iam:AddUserToGroup",
]
LOG_TAMPER_ACTIONS = [
    "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors",
]
KMS_ADMIN_ACTIONS = [
    "kms:ScheduleKeyDeletion", "kms:DisableKey", "kms:PutKeyPolicy", "kms:CreateGrant",
    "kms:DisableKeyRotation", "kms:CreateKey", "kms:ImportKeyMaterial", "kms:DeleteImportedKeyMaterial",
]
IAM_CHANGE_EVENTS = [
    "CreateUser", "DeleteUser", "CreateRole", "DeleteRole", "UpdateAssumeRolePolicy",
    "AttachUserPolicy", "DetachUserPolicy", "PutUserPolicy", "DeleteUserPolicy",
    "AttachGroupPolicy", "DetachGroupPolicy", "PutGroupPolicy", "DeleteGroupPolicy",
    "AttachRolePolicy", "DetachRolePolicy", "PutRolePolicy", "DeleteRolePolicy",
    "AddUserToGroup", "RemoveUserFromGroup", "CreatePolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion",
    "CreateAccessKey", "DeleteAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "DeleteLoginProfile",
    "PutUserPermissionsBoundary", "PutRolePermissionsBoundary",
]
# (이벤트 이름, 리전 종류, 위험 여부)  리전 종류 iam=us-east-1, all=조회 리전 전체
NOTABLE_EVENTS = [
    ("ConsoleLogin", "all", None),            # 루트 또는 실패일 때만 위험 (아래에서 판정)
    ("DeactivateMFADevice", "iam", True),
    ("DeleteVirtualMFADevice", "iam", True),
    ("StopLogging", "all", True),
    ("DeleteTrail", "all", True),
    ("CreateAccessKey", "iam", False),
    ("CreateLoginProfile", "iam", False),
    ("GetFederationToken", "all", False),
]

GRADE_ORDER = {"위험": 0, "권고": 1, "정보": 2}


def checks_for_control(control_id):
    return [cid for cid, c in CHECKS.items() if control_id in c["controls"]]


def validate():
    """레지스트리 자체 점검 (테스트에서 호출)."""
    problems = []
    for cid, c in CHECKS.items():
        for ctl in c["controls"]:
            if ctl not in CONTROLS:
                problems.append("%s: 알 수 없는 통제 %s" % (cid, ctl))
        if c["grade"] not in GRADE_ORDER:
            problems.append("%s: 등급 %s" % (cid, c["grade"]))
    for ctl, meta in CONTROLS.items():
        if meta["coverage"] not in COVERAGE:
            problems.append("%s: 충족 수준 %s" % (ctl, meta["coverage"]))
        if not checks_for_control(ctl):
            problems.append("%s: 연결된 점검 없음" % ctl)
    return problems
