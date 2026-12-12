# ISMS-P 통제 중심 IAM 점검·증적 설계

이 문서는 aws_iam_vulncheck 를 ISMS-P 인증기준 통제에서 출발하도록 다시 짠 설계표다.
코드의 단일 원천은 `iamcheck/registry.py` 이고, 아래 2·3절 표는 그 레지스트리에서 뽑은 것이다. 레지스트리를 바꾸면 이 표도 같이 고친다.

## 1. 원칙

- **통제에서 출발한다.** ISMS-P 인증기준(고시 별표 7, 안내서 2023.11) 101개 가운데 AWS IAM 과 그에 붙은 소스(자격 증명 보고서, IAM API, IAM Access Analyzer, IAM·STS·루트 활동의 CloudTrail 기록)로 점검하거나 증적을 낼 수 있는 20개를 골랐다. 기존 12개 점검은 그 통제에 붙이고, 겹치는 것은 합쳤다. 예전에 참고한 SK쉴더스 가이드와 AWS 모범사례는 판정 근거로 쓰지 않는다.
- **판정할 수 없는 것은 억지로 판정하지 않는다.** 신청·승인 절차, 인사 정보 대조, 정기 검토 수행 같은 절차·조직 영역은 통제마다 "자동 점검 범위 밖"으로 적는다. 나머지 81개 통제는 통째로 이 도구의 자동 점검 범위 밖이다.
- **판정과 증적까지만 한다.** 조치(키 삭제, 정책 변경 등)는 하지 않는다. 도구 권한도 읽기 전용이다 (증적 버킷 쓰기만 예외).
- **목표는 감사인이 받아들이는 증적이다.** 법적 효력이 있는 보고서가 아니다. 그래서 판정마다 "어떤 AWS 원천에서 왔고, 누가 어떻게 다시 확인할 수 있는지"를 남긴다.
- **인증기준 문장은 요지다.** `criterion` 필드는 원문이 아니라 요지다. 심사 대응 문서에는 안내서 원문을 인용한다.

충족 수준은 이렇게 나눈다.

| 충족 수준 | 뜻 |
|---|---|
| 완전 충족 | 그 통제의 기술적 확인사항(AWS 계정 범위)을 API 결과만으로 판정한다. 정책·절차 문서는 따로 있어야 한다 |
| 부분 충족 | 기술적 확인사항 일부만 판정한다. 나머지는 절차·문서·다른 서비스 설정이 필요하다 |
| 증적 보조 | 판정을 하지 않거나 참고 판정만 하고, 심사 때 내는 증적의 일부로 쓴다 |

점검 등급은 **위험**(실패하면 그 통제의 기술적 요구를 어긴 것으로 본다), **권고**(개선 권고), **정보**(판정 없이 증적만 수집)다.
통제 판정은 연결된 점검을 묶어 "자동 점검 기준 미흡 / 권고 사항 있음 / 일부 점검 불가 / 증적 수집 / 자동 점검 항목 충족" 가운데 하나로 낸다. 충족 수준이 부분 충족·증적 보조인 통제는 "자동 점검 항목 충족"이어도 통제 충족을 뜻하지 않는다.

## 2. 통제별 설계표 (20개)

| 통제 | 항목 | 충족 수준 | 점검 | 자동 점검 범위 밖 (문서·절차·다른 서비스) |
|---|---|---|---|---|
| 1.2.1 | 정보자산 식별 | 증적 보조 | IAM-11 IAM 주체 소유자 태그 | 자산 분류기준과 전체 자산 목록(IAM 밖 자산 포함) |
| 2.1.3 | 정보자산 관리 | 증적 보조 | IAM-11 IAM 주체 소유자 태그 | 자산 취급 절차서, 책임자 지정 근거 |
| 2.2.1 | 주요 직무자 지정 및 관리 | 증적 보조 | IAM-12 관리자급·과도한 권한 보유 주체 | 공식 주요 직무자 지정 목록과 대조; 지정·해제 절차 |
| 2.2.2 | 직무 분리 | 증적 보조 | IAM-19 직무 분리 위반 조합 (IAM 관리 + 로그 변조) | 직무 분리 기준서; 분리가 어려운 경우의 보완통제 기록 |
| 2.2.5 | 퇴직 및 직무변경 관리 | 증적 보조 | IAM-05 장기 미사용 액세스 키, IAM-09 장기 미사용 사용자·역할 | 인사 퇴직·전보 목록과 계정 대조; 회수 처리 기록 |
| 2.3.4 | 외부자 계약 변경 및 만료 시 보안 | 증적 보조 | IAM-18 외부 계정 신뢰·외부 접근 | 외부자 계약 기간과 신뢰 계정 대조; 회수 확인서 |
| 2.5.1 | 사용자 계정 관리 | 부분 충족 | IAM-07 사용자 직접 정책 연결, IAM-09 장기 미사용 사용자·역할, IAM-12 관리자급·과도한 권한 보유 주체, IAM-17 미사용 서비스 권한 (서비스별 마지막 접근) | 계정 신청·승인 기록; 권한이 업무에 필요한지에 대한 판단 |
| 2.5.2 | 사용자 식별 | 부분 충족 | IAM-01 루트 계정 액세스 키 존재, IAM-02 루트 계정 사용, IAM-11 IAM 주체 소유자 태그 | 공용 계정 사용 승인 기록 (이름·패턴으로 추정만 가능) |
| 2.5.3 | 사용자 인증 | 부분 충족 | IAM-03 루트 계정 MFA, IAM-04 콘솔 사용자 MFA, IAM-14 MFA 강제 정책 조건, IAM-20 주의 IAM·STS·CloudTrail 이벤트 | 로그인 실패 횟수 제한 (IAM 콘솔에 잠금 기능 없음, SSO·IdP 쪽 설정) |
| 2.5.4 | 비밀번호 관리 | 완전 충족 | IAM-06 액세스 키 교체 주기, IAM-08 계정 비밀번호 정책 | 내부 비밀번호 정책 문서 (판정 기준값의 근거) |
| 2.5.5 | 특수 계정 및 권한 관리 | 부분 충족 | IAM-01 루트 계정 액세스 키 존재, IAM-02 루트 계정 사용, IAM-03 루트 계정 MFA, IAM-12 관리자급·과도한 권한 보유 주체 | 특수 권한 부여 승인 기록; 외부자 특수 권한 회수 시점 |
| 2.5.6 | 접근권한 검토 | 부분 충족 | IAM-05 장기 미사용 액세스 키, IAM-09 장기 미사용 사용자·역할, IAM-16 IAM 권한 변경 이력 수집, IAM-17 미사용 서비스 권한 (서비스별 마지막 접근) | 정기 검토를 실제로 했다는 기록 (이 도구의 주간 검토 기록으로 일부 대체); 90일 넘는 이력은 S3 트레일 로그 보존 설정 |
| 2.6.2 | 정보시스템 접근 | 증적 보조 | IAM-14 MFA 강제 정책 조건, IAM-15 특수권한자 접속 위치 제한 조건 | 접근 허용 위치·수단 정의서; 네트워크 계층 통제(보안그룹·VPN 등) |
| 2.6.6 | 원격접근 통제 | 증적 보조 | IAM-04 콘솔 사용자 MFA, IAM-10 장기 자격 증명(액세스 키)으로 호출하는 사용자, IAM-14 MFA 강제 정책 조건, IAM-15 특수권한자 접속 위치 제한 조건 | 원격 접근 승인 기록; 접속 단말 지정 |
| 2.7.2 | 암호키 관리 | 증적 보조 | IAM-21 KMS 키 관리 권한 보유자 | 키 생명주기 절차서; KMS 키 정책(리소스 정책)은 이 도구 범위 밖 |
| 2.9.4 | 로그 및 접속기록 관리 | 부분 충족 | IAM-13 CloudTrail 트레일 구성, IAM-19 직무 분리 위반 조합 (IAM 관리 + 로그 변조) | 보존기간 (S3 수명주기·Object Lock 설정, IAM 범위 밖); 로그 관리 절차서 |
| 2.9.5 | 로그 및 접속기록 점검 | 증적 보조 | IAM-02 루트 계정 사용, IAM-16 IAM 권한 변경 이력 수집, IAM-20 주의 IAM·STS·CloudTrail 이벤트 | 사람이 점검 결과를 검토했다는 기록 (주간 검토 기록으로 연결) |
| 2.10.2 | 클라우드 보안 | 부분 충족 | IAM-04 콘솔 사용자 MFA, IAM-06 액세스 키 교체 주기, IAM-10 장기 자격 증명(액세스 키)으로 호출하는 사용자, IAM-12 관리자급·과도한 권한 보유 주체 | 사업자와의 책임 분담 계약; 클라우드 위험평가 |
| 2.11.2 | 취약점 점검 및 조치 | 증적 보조 | IAM-22 점검 실행 기록과 조치 확인 | 점검 계획서; 조치 결과 보고 체계 |
| 2.11.3 | 이상행위 분석 및 모니터링 | 증적 보조 | IAM-20 주의 IAM·STS·CloudTrail 이벤트 | 실시간 모니터링 체계 전체 (이 도구는 일 단위 IAM·STS 이벤트만 본다) |

## 3. 점검별 설계표 (22개)

굵은 줄기만 적었다. 기준값(30일, 90일, 재사용 제한 개수 등)은 ISMS-P 가 수치를 정하지 않으므로 내부 정책 값이고, 환경변수로 바꾼다. 실행 때 쓴 값은 증적 JSON 의 `checks[].thresholds` 와 `config` 에 그대로 남는다.

| 점검 | 통제 | 등급 | 즉시 알림 | 기존 | AWS 원천 (API·소스) | 판정 규칙 | 감사인 재확인 방법 |
|---|---|---|---|---|---|---|---|
| IAM-01 루트 계정 액세스 키 존재 | 2.5.5, 2.5.2 | 위험 | 예 | [1] | iam:GetAccountSummary (AccountAccessKeysPresent)<br>자격 증명 보고서 <root_account> 행 | AccountAccessKeysPresent 가 0 이고 보고서 루트 행의 access_key_1/2_active 가 false 면 양호 | IAM 콘솔 > 보안 자격 증명(루트) 또는 `aws iam get-account-summary` |
| IAM-02 루트 계정 사용 | 2.5.2, 2.5.5, 2.9.5 | 위험 |  | [2] | 자격 증명 보고서 <root_account> 행 (password_last_used, access_key_N_last_used_date)<br>CloudTrail LookupEvents Username=root (조회 기간 전체, 페이지 끝까지) | 조회 기간(기본 90일) 안에 루트 로그인·키 사용이 없으면 양호. 이벤트가 있으면 eventID 목록을 증적으로 남긴다 | CloudTrail 이벤트 기록에서 사용자 이름 root 로 필터, 또는 S3 트레일 로그에서 userIdentity.type=Root |
| IAM-03 루트 계정 MFA | 2.5.3, 2.5.5 | 위험 | 예 | 신규 | iam:GetAccountSummary (AccountMFAEnabled)<br>자격 증명 보고서 <root_account> mfa_active | AccountMFAEnabled=1 이면 양호 | IAM 콘솔 > 대시보드 보안 권장 사항, 또는 `aws iam get-account-summary` |
| IAM-04 콘솔 사용자 MFA | 2.5.3, 2.10.2, 2.6.6 | 위험 |  | [10] | 자격 증명 보고서 (password_enabled, mfa_active) | 콘솔 비밀번호가 있는 모든 사용자의 mfa_active 가 true 면 양호 | IAM 콘솔 > 사용자 목록의 MFA 열, 또는 자격 증명 보고서 다운로드 |
| IAM-05 장기 미사용 액세스 키 | 2.5.6, 2.2.5 | 위험 |  | [3] | 자격 증명 보고서 (access_key_N_active, last_used_date, last_rotated) | 활성 키 중 마지막 사용(없으면 발급일)이 key_unused_days 를 넘은 키가 없으면 양호 | IAM 콘솔 > 사용자 > 보안 자격 증명의 '마지막 사용', 또는 `aws iam get-access-key-last-used` |
| IAM-06 액세스 키 교체 주기 | 2.5.4, 2.10.2 | 위험 |  | [4] | 자격 증명 보고서 (access_key_N_last_rotated) | 활성 키의 발급(교체) 후 경과일이 key_rotation_days 이하이면 양호 | 자격 증명 보고서의 access_key_N_last_rotated 열 |
| IAM-07 사용자 직접 정책 연결 | 2.5.1 | 위험 |  | [5] | iam:GetAccountAuthorizationDetails (UserPolicyList, AttachedManagedPolicies) | 사용자에게 직접 연결된 관리형·인라인 정책이 없으면 양호 (그룹·역할로 부여) | IAM 콘솔 > 사용자 > 권한 탭에서 '직접 연결됨' 정책 |
| IAM-08 계정 비밀번호 정책 | 2.5.4 | 위험 |  | [6] | iam:GetAccountPasswordPolicy<br>자격 증명 보고서 (password_last_changed) | 복잡도(2종 10자 이상 또는 3종 8자 이상), 최대 사용기간 password_max_age_days 이하, 재사용 제한 password_reuse_min 이상, 콘솔 사용자의 비밀번호 변경 경과일이 기준 이하 | IAM 콘솔 > 계정 설정 > 비밀번호 정책, 또는 `aws iam get-account-password-policy` |
| IAM-09 장기 미사용 사용자·역할 | 2.5.6, 2.2.5, 2.5.1 | 위험 |  | [7], [11] 통합 | 자격 증명 보고서 (password_last_used, access_key_N_last_used_date, user_creation_time)<br>iam:GetAccountAuthorizationDetails (RoleDetailList.RoleLastUsed) | 마지막 활동(없으면 생성일) 후 principal_inactive_days 를 넘은 사용자·역할이 없으면 양호 (서비스 연결 역할 제외) | IAM 콘솔 > 사용자·역할 목록의 '마지막 활동' 열 |
| IAM-10 장기 자격 증명(액세스 키)으로 호출하는 사용자 | 2.10.2, 2.6.6 | 권고 |  | [8] 재작성 | 자격 증명 보고서 (access_key_N_active, last_used_date, last_used_service) | 조회 기간 안에 IAM 사용자 액세스 키가 쓰인 기록이 없으면 양호 (역할·임시 자격 증명 사용 권고) | 자격 증명 보고서의 access_key_N_last_used_date / last_used_service |
| IAM-11 IAM 주체 소유자 태그 | 1.2.1, 2.1.3, 2.5.2 | 권고 |  | [9] | iam:GetAccountAuthorizationDetails (UserDetailList.Tags, RoleDetailList.Tags) | 모든 사용자(와 서비스 연결 역할이 아닌 역할)에 필수 태그(REQUIRED_TAG_KEYS, 비우면 태그 1개 이상)가 있으면 양호 | IAM 콘솔 > 사용자·역할 > 태그 탭 |
| IAM-12 관리자급·과도한 권한 보유 주체 | 2.5.1, 2.5.5, 2.10.2, 2.2.1 | 위험 |  | [12] | iam:GetAccountAuthorizationDetails (사용자·그룹·역할 정책과 기본 버전 문서) | Action '*'(Resource '*'), 'iam:*', Resource '*' 에 대한 iam:PassRole 을 가진 사용자·역할을 특수권한자 목록으로 남긴다 (2.2.1 주요 직무자 목록과 대조하는 증적). 이 가운데 조건 없이 그런 권한을 가진 IAM 사용자(장기 자격 증명)가 없으면 양호. 역할은 목록에만 올리고 판정에서 뺀다 | IAM 콘솔 > 정책 > 해당 정책 > 연결된 엔터티, 정책 JSON |
| IAM-13 CloudTrail 트레일 구성 | 2.9.4 | 위험 | 예 | 신규 | cloudtrail:DescribeTrails<br>cloudtrail:GetTrailStatus<br>cloudtrail:GetEventSelectors | 로깅 중(IsLogging)이고 멀티 리전·전역 서비스 이벤트 포함·로그 파일 무결성 검증이 켜진 트레일이 하나 이상 있고, 그 트레일이 관리 이벤트를 읽기·쓰기 모두(All) 기록하면 양호 | CloudTrail 콘솔 > 추적, 또는 `aws cloudtrail describe-trails` / `get-trail-status` |
| IAM-14 MFA 강제 정책 조건 | 2.5.3, 2.6.6, 2.6.2 | 권고 |  | 신규 | iam:GetAccountAuthorizationDetails (정책 문서의 aws:MultiFactorAuthPresent / MultiFactorAuthAge 조건) | 콘솔 비밀번호가 있는 사용자 모두에게 MFA 조건이 들어간 정책(사용자·그룹)이 적용돼 있으면 양호 | 사용자의 그룹·정책 JSON 에서 Condition 의 aws:MultiFactorAuthPresent 키 |
| IAM-15 특수권한자 접속 위치 제한 조건 | 2.6.2, 2.6.6 | 권고 |  | 신규 | iam:GetAccountAuthorizationDetails (aws:SourceIp, aws:SourceVpc, aws:SourceVpce 조건) | 관리자급 IAM 사용자 모두에게 접속 위치 제한 조건이 붙은 정책이 있으면 양호 (역할과 네트워크 계층 통제는 범위 밖) | 정책 JSON 의 Condition 에서 aws:SourceIp / aws:SourceVpc / aws:SourceVpce |
| IAM-16 IAM 권한 변경 이력 수집 | 2.5.6, 2.9.5 | 정보 |  | 신규 | CloudTrail LookupEvents (us-east-1, IAM 쓰기 이벤트 이름별, 직전 실행 이후) | 판정하지 않는다. 직전 실행 이후의 계정·권한 변경 이벤트 eventID 목록을 증적으로 남긴다 | CloudTrail 이벤트 기록(us-east-1)에서 이벤트 이름·eventID 로 검색 |
| IAM-17 미사용 서비스 권한 (서비스별 마지막 접근) | 2.5.6, 2.5.1 | 권고 |  | 신규 | iam:GenerateServiceLastAccessedDetails<br>iam:GetServiceLastAccessedDetails | 허용된 서비스 중 unused_service_days 동안 접근하지 않은 서비스가 있는 주체가 없으면 양호 | IAM 콘솔 > 사용자·역할 > 마지막 액세스 탭 |
| IAM-18 외부 계정 신뢰·외부 접근 | 2.3.4 | 위험 |  | 신규 | iam:GetAccountAuthorizationDetails (RoleDetailList.AssumeRolePolicyDocument)<br>access-analyzer:ListAnalyzers<br>access-analyzer:ListFindings (ACTIVE) | 허용 목록(ALLOWED_EXTERNAL_ACCOUNTS)에 없는 외부 계정이나 '*' 를 믿는 역할이 없고, 외부 접근 분석기가 있으며 활성 결과가 없으면 양호 | IAM Access Analyzer 콘솔 > 결과, 역할 > 신뢰 관계 탭 |
| IAM-19 직무 분리 위반 조합 (IAM 관리 + 로그 변조) | 2.2.2, 2.9.4 | 권고 |  | 신규 | iam:GetAccountAuthorizationDetails | IAM 권한 관리(iam:Put*/Attach*/Create*Policy* 등)와 로그 중지·삭제(cloudtrail:StopLogging, DeleteTrail, UpdateTrail, PutEventSelectors)를 함께 가진 주체가 없으면 양호 | 해당 주체의 정책 JSON |
| IAM-20 주의 IAM·STS·CloudTrail 이벤트 | 2.11.3, 2.9.5, 2.5.3 | 위험 | 예 | 신규 | CloudTrail LookupEvents (us-east-1 과 HOME/EXTRA 리전, 직전 실행 이후) | 루트 ConsoleLogin, ConsoleLogin 실패, MFA 해제·삭제, 트레일 중지·삭제가 없으면 양호. 액세스 키·로그인 프로필 생성, 외부 페더레이션 토큰은 참고 이벤트로 남긴다 | CloudTrail 이벤트 기록에서 eventID 로 검색 |
| IAM-21 KMS 키 관리 권한 보유자 | 2.7.2 | 정보 |  | 신규 | iam:GetAccountAuthorizationDetails | 판정하지 않는다. kms:ScheduleKeyDeletion, DisableKey, PutKeyPolicy, CreateGrant 등 키 관리 작업을 신원 정책으로 가진 주체 목록을 남긴다 (KMS 키 정책 쪽 권한은 범위 밖) | KMS 콘솔 > 키 > 키 정책, IAM 정책 시뮬레이터 |
| IAM-22 점검 실행 기록과 조치 확인 | 2.11.2 | 정보 |  | 도구 전체 | 이 실행의 증적 JSON<br>직전 실행 JSON 과의 비교(실패→통과) | 판정하지 않는다. 이번 실행이 있었다는 사실과 실패→통과 비교 결과를 남긴다 | S3 증적 버킷의 실행 JSON 과 해시, Object Lock 보존 설정 |

### 점검별로 증적 JSON 에 남는 것

모든 점검에 공통으로 `check_id, controls, basis(통제 번호·요지), grade, status, summary, rule, thresholds, findings, limits, evidence.source_ids, evidence.cloudtrail_event_ids, reverify, provenance(tool_derived), trust(C)` 가 남는다. 점검별 추가 필드는 아래와 같다.

| 점검 | findings / data 에 남는 것 |
|---|---|
| IAM-01, 03 | 계정 요약의 AccountAccessKeysPresent·AccountMFAEnabled 원본 응답, 자격 증명 보고서 루트 행 |
| IAM-02 | 보고서 루트 행의 마지막 사용 열, 루트 이벤트 eventID·이벤트 이름·리전·출발지 IP |
| IAM-04, 05, 06, 10 | 사용자·키 슬롯·경과일·마지막 사용 서비스 (보고서 CSV 원본은 base64 로, CSV SHA-256 은 `derived.csv_sha256` 으로) |
| IAM-07 | 사용자별 직접 연결 관리형·인라인 정책 이름 |
| IAM-08 | 비밀번호 정책 원본 응답, 길이·문자 종류·최대 사용기간·재사용 제한 판정값, 사용자별 비밀번호 경과일 |
| IAM-09 | 사용자 마지막 활동 시각, 역할 RoleLastUsed |
| IAM-11 | 주체별 누락 태그 키 |
| IAM-12 | `data.privileged_inventory`: 특수권한 주체 전체(사용자·역할), 사유, 조건 유무. 2.2.1 주요 직무자 목록과 대조하는 용도 |
| IAM-13 | 트레일별 로깅 여부·멀티 리전·전역 이벤트·무결성 검증·관리 이벤트 읽기/쓰기 범위·S3 버킷·마지막 전송 오류 |
| IAM-14, 15 | MFA·접속 위치 조건이 없는 사용자 |
| IAM-16 | `data.changes`: 이벤트 eventID·이름·시각·행위자·대상·오류 코드 (조회 창: 직전 실행 이후) |
| IAM-17 | 주체별 미사용 서비스 네임스페이스 |
| IAM-18 | 신뢰하는 외부 계정 ID·조건 유무, Access Analyzer 결과 ID·리소스·주체 |
| IAM-19 | 주체별 보유한 IAM 관리 작업과 로그 변조 작업 |
| IAM-20 | 위험 이벤트(루트 로그인, 로그인 실패, MFA 해제, 트레일 중지·삭제) eventID, `data.reference_events` 참고 이벤트 |
| IAM-21 | 주체별 KMS 키 관리 작업 |
| IAM-22 | 실패→통과 건수, 양호→미흡 점검 목록 (상세는 문서 최상위 `remediation`) |

## 4. 기존 12개 점검의 자리

| 기존 | 새 점검 | 바뀐 점 |
|---|---|---|
| [1] 루트 Access Key | IAM-01 | 자격 증명 보고서 루트 행도 함께 본다 |
| [2] 루트 사용 이력 | IAM-02 | 최근 50건이 아니라 90일 전체(페이지 끝까지, 상한은 설정값)와 자격 증명 보고서로 판정 |
| [3] 30일 미사용 키 | IAM-05 | 사용자별 API 호출 대신 자격 증명 보고서 한 장에서 판정 |
| [4] 90일 미교체 키 | IAM-06 | 같음 |
| [5] 직접 정책 연결 | IAM-07 | GetAccountAuthorizationDetails 한 번으로 판정 |
| [6] 비밀번호 정책 | IAM-08 | 재사용 제한(PasswordReusePrevention) 추가. 사용자 비밀번호 경과일은 마지막 로그인이 아니라 password_last_changed 로 계산 (기존 계산 오류 수정) |
| [7] 90일 미사용 계정 | IAM-09 | [11]과 합침 |
| [8] STS 미사용 직접 핸들링 | IAM-10 | 최근 이벤트 50건 대신 "조회 기간 안에 장기 액세스 키로 호출한 사용자 목록"으로 바꿈 |
| [9] 태그 미설정 | IAM-11 | 역할까지 보고, 필수 태그 키를 설정할 수 있음 |
| [10] MFA 미설정 | IAM-04 | 루트 MFA 는 IAM-03 으로 분리 |
| [11] 유휴 Role·User | IAM-09 | 90~180일 구간 대신 기준일 초과 전체 |
| [12] 과도한 권한 | IAM-12 | 그룹 정책까지 펼쳐 보고, NotAction 허용도 잡음. Resource '*' 단독은 너무 넓게 걸려 빼고, 특수권한 목록을 증적으로 남김 |

빈 곳 9개는 IAM-13(2.9.4), IAM-03·14(2.5.3), IAM-08 재사용 제한(2.5.4), IAM-16·17(2.5.6), IAM-18(2.3.4), IAM-19(2.2.2), IAM-14·15(2.6.2, 2.6.6), IAM-20(2.11.3), IAM-21(2.7.2)로 채웠다.

## 5. 증적의 근거와 신뢰 수준

### 5.1 신뢰 수준

증적 JSON 의 모든 항목에 `provenance` 와 `trust` 가 붙는다.

| 수준 | provenance | 무엇인가 | 감사인이 독립적으로 확인하는 방법 |
|---|---|---|---|
| A | aws_api | AWS 가 돌려준 원본 응답, 자격 증명 보고서, CloudTrail 이벤트 | RequestId·eventID·GeneratedTime 으로 AWS 쪽 기록과 대조. 현재 상태는 같은 API·콘솔 화면으로 다시 조회 |
| B | tool_derived | 도구가 연결했지만 근거 eventID 가 붙은 판단 (실패→통과 + 조치 이벤트) | CloudTrail 이벤트 기록이나 S3 트레일 로그에서 eventID 검색 |
| C | tool_derived | 원천에 판정 규칙을 적용한 결과 | 문서의 rule·thresholds·source_ids 로 누구나 다시 계산 |
| D | human | 검토자 의견·조치 기록 | 작성자 진술. 검토 대상 문서 해시와 묶여 있어 무엇을 보고 썼는지는 확인 가능 |

Discord 폼으로 들어온 검토 기록에는 `discord` 블록(provenance `discord_signed`, trust B)이 붙는다. Discord 가 서명한 요청 원문과 서명이라 "이 Discord 계정이 이 내용을 이 시각에 제출했다"는 공개 키로 누구나 다시 검증할 수 있다. 하지만 검토자 신원(`reviewer_identity`)은 여전히 D 다. Discord 계정 주인이 누구인지는 Discord 계정 보안과 대응표에 달려 있기 때문이다.

### 5.2 JSON 이 2차 증적인 이유와 1차에 가깝게 만드는 장치

JSON 은 도구가 AWS 를 읽어 옮겨 적은 사본이므로 그 자체로는 2차 증적이다. 감사인이 "이 값이 정말 그 시각 AWS 에서 나왔고 이후 바뀌지 않았나"를 확인할 수 있도록 아래 장치를 둔다.

1. **원본 응답 전체 보존.** 요약이 아니라 API 응답 전체를 `sources[].response` 에 넣고, 응답마다 SHA-256 을 붙인다. 자격 증명 보고서는 CSV 원본을 그대로(base64) 남기고 AWS 가 만든 시각(GeneratedTime)을 함께 적는다.
2. **AWS 쪽 식별자.** 호출마다 RequestId 를, 이벤트마다 eventID 를 남긴다. 트레일이 읽기 관리 이벤트까지 기록하면(IAM-13 이 이 조건을 본다) 도구의 조회 호출 자체가 CloudTrail 에 같은 requestID 로 남는다. 그래서 "이 시각에 이 역할이 이 API 를 불렀다"를 AWS 기록으로 대조할 수 있다. 단, 읽기 호출의 응답 본문은 CloudTrail 에 남지 않는 경우가 많아 응답 내용 자체는 4번 이후 장치로 지킨다.
3. **수집 주체와 실행 식별.** 수집에 쓴 역할 ARN(sts:GetCallerIdentity), Lambda 요청 ID, 함수 ARN·버전, 도구 버전, 레지스트리 SHA-256 을 남긴다. 판정 규칙이 바뀌면 레지스트리 해시가 바뀐다.
4. **문서 해시.** `integrity` 를 뺀 문서를 정규화 JSON(키 정렬, 공백 없음, UTF-8)으로 만들어 SHA-256 을 계산한다. `python -m iamcheck.verify run.json` 으로 누구나 다시 계산할 수 있다.
5. **해시 체인.** 각 실행 문서는 직전 실행 문서의 키와 해시를 담는다. 중간 문서가 빠지거나 바뀌면 체인이 끊긴다. 해시가 안 맞는 직전 문서는 비교 기준으로 쓰지 않고 그 사실을 기록한다.
6. **불변 저장.** S3 Object Lock(기본 COMPLIANCE, 3년) 버킷에 올린다. 올릴 때 ChecksumSHA256 을 보내 S3 가 받은 바이트를 스스로 검증하고 체크섬을 객체에 남긴다. 보존 기간 동안은 계정 루트도 지우거나 덮어쓸 수 없다.
7. **CloudTrail 로그 자체의 무결성.** 트레일의 로그 파일 무결성 검증(digest)이 켜져 있으면(IAM-13) 감사인은 `aws cloudtrail validate-logs` 로 근거 eventID 가 들어 있는 로그 파일이 바뀌지 않았는지 확인할 수 있다.

남는 한계도 적어 둔다.

- 도구 코드가 응답을 꾸며낼 가능성은 해시로 막을 수 없다. RequestId 대조(2번), 고정된 함수 버전(3번), 코드 검토로 줄인다.
- CloudTrail 이벤트 기록(LookupEvents)은 관리 이벤트 90일까지만 조회된다. 그보다 오래된 근거는 S3 트레일 로그에서 찾는다.
- 정책 분석은 신원 기반 정책의 Allow 만 본다. Deny, 권한 경계, SCP, 리소스 정책, KMS 키 정책은 반영하지 않으므로 "정책상 부여된 권한"이다.
- 자격 증명 보고서는 최대 4시간 전에 만들어진 것일 수 있다. GeneratedTime 을 보고 판단한다.

## 6. 증적 JSON 구조

하나의 실행이 하나의 JSON 원본을 만든다 (`schema_version` 2.0).

| 필드 | 내용 |
|---|---|
| tool | 이름, 버전, 레지스트리 버전, 레지스트리 SHA-256 |
| run | run_id, started_at·finished_at(UTC), trigger, Lambda 요청 ID, 함수 ARN·버전 |
| account | 계정 ID, 수집 주체 ARN, 그 근거 source_id |
| regions | 홈 리전, IAM 이벤트 리전(us-east-1), CloudTrail 조회 리전, Access Analyzer 리전 |
| config | 판정 기준값과 주기 (웹훅·메일 주소 같은 비밀·개인정보는 뺌) |
| trust_levels | 신뢰 수준 범례 |
| summary | 상태별·등급별 개수, 즉시 알림 점검 |
| controls[] | 통제 번호·이름·요지·충족 수준·판정·연결 점검·자동 점검 범위 밖 항목 |
| checks[] | 3절의 점검 기록 |
| remediation | 직전 실행(키·해시·시각), 실패→통과 목록(근거 eventID, verification, reviewer_note), 양호→미흡 목록 |
| review_status | 검토 주기, 마지막 검토 기록 키·시각, 다음 기한, 기한 초과 여부 |
| sources[] | source_id, provenance, trust, service, operation, region, params, called_at, request_id, http_status, response, response_sha256, error |
| chain | 직전 실행 문서 키, 해시, 해시 검증 결과 |
| storage | 버킷·키, 불변 여부, Object Lock 모드·보존 일수 |
| integrity | 해시 알고리즘, 정규화 방법, content_sha256 |

저장 위치: `{prefix}/runs/{계정}/{YYYY}/{MM}/{DD}/{YYYYMMDDTHHMMSSZ}_{run_id}.json`, 보고서는 같은 경로의 `reports/…html`, 검토 기록은 `reviews/{계정}/…json`.

## 7. 운영 흐름

1. **매일 점검.** EventBridge 스케줄이 Lambda 를 부른다. 22개 점검을 돌려 JSON 원본을 만들고 해시를 붙여 Object Lock 버킷에 저장한다. 같은 JSON 으로 HTML 보고서를 만들어 저장하고 메일로 보낸다. Discord 는 요약 알림만 보낸다.
2. **즉시 알림.** 레지스트리에서 `immediate_alert` 인 점검(루트 키, 루트 MFA, 트레일 구성, 주의 이벤트)이 실패하면 알림 제목에 "[즉시 확인]"을 붙여 바로 보낸다.
3. **실패→통과 재검증.** 직전 실행의 발견 사항이 이번에 사라지면, 레지스트리의 조치 이벤트(EnableMFADevice, DeleteAccessKey 등)를 직전 실행 이후 us-east-1 CloudTrail 에서 찾아 대상 이름이 맞는 eventID 를 붙인다. 찾으면 `cloudtrail_matched`(B), 못 찾으면 `unexplained`(C)로 두고 `reviewer_note` 를 비워 둔다.
> **Discord 검토 입력은 데모용 임시 방식이다.** 실제 심사 증적용이 아니며, 실제 환경에서는 검토자가 어떤 계정으로 입력했고 그 신원을 어떻게 확인했는지가 남는 방식(IAM·IAM Identity Center 인증 호출, 회사 SSO, SSO에 묶인 Slack과 보호된 ID 대응표)으로 바꿔야 한다.

4. **주간 검토.** `REVIEW_CADENCE_DAYS`(기본 7일) 주기로 `{"action":"review_bundle"}` 을 부르면 그 기간 일일 JSON 키·해시와 근거 없는 실패→통과 목록을 묶어 Discord 로 검토를 요청한다. 검토자는 `{"action":"submit_review", "reviewer":…, "opinion":…, "actions":[…], "transition_notes":{…}}` 로 기록을 남긴다. 기록에는 검토한 일일 JSON 의 해시가 박히고, 기록 자체도 해시를 붙여 Object Lock 으로 저장한다. Discord 는 알림 역할만 하고 기록의 원본은 이 JSON 이다.
   데모에서는 검토 요청 메시지의 버튼(또는 `/isms-review` 명령)으로 Discord 입력 폼(검토 일시, 조치 내역, 검토 의견, 실패→통과 메모)을 열어 같은 기록을 남길 수 있다. Lambda 함수 URL 이 모든 요청의 Ed25519 서명과 서명 시각을 확인하고, 기록에 서명된 원문·서명·사용자 ID·대응표 버전과 해시를 함께 남긴다.
5. **검토 기한 확인.** 매일 실행이 마지막 검토 기록을 보고 기한이 지났으면 보고서와 알림에 표시한다.

## 8. 자동 점검 범위 밖

- ISMS-P 101개 중 2절의 20개를 뺀 81개 통제 전체 (관리체계 수립·운영, 물리 보안, 개인정보 처리 단계 등).
- 2절 표의 "자동 점검 범위 밖" 열에 적은 항목 (승인 기록, 인사 정보 대조, 절차서, 다른 서비스 설정).
- 조치 자체. 도구는 아무것도 바꾸지 않는다.

## 9. 확인이 더 필요한 점

- 통제 번호·이름은 2023.11 안내서를 반영한 해설 자료 두 곳으로 대조했다. 안내서 원본과 한 번 대조해야 한다.
- 기준값(30일, 90일, 재사용 제한 1개 이상, 비밀번호 복잡도)은 내부 정책으로 정해 문서화해야 감사 근거가 된다.
- 검토자 신원은 호출 경로가 보증하는 만큼만 믿을 수 있다. Discord 폼은 Discord 계정까지만 증명하므로 데모용이다. 실제 환경은 IAM·IAM Identity Center 인증 호출이나 SSO에 묶인 Slack(보호된 ID 대응표 포함)으로 바꾼다. Slack + SSO 를 다음 단계로 검토 중이다.
- 검토자 대응표는 증적 접두어 밖에 두고 관리자만 고칠 수 있게 보호하며, 변경을 CloudTrail 데이터 이벤트로 남겨야 한다.
