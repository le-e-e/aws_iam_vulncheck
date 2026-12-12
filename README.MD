# AWS IAM 취약점 점검 서비스

AWS Lambda를 활용한 자동화된 IAM 보안 점검 및 ISMS-P 증적 수집 도구입니다.

ISMS-P 인증기준(2023.11 안내서) 가운데 IAM으로 점검하거나 증적을 낼 수 있는 20개 통제에서 출발해 점검 항목을 다시 짰다.
예전에 참고한 SK 쉴더스 클라우드 보안 가이드와 AWS 보안 모범사례의 12개 점검은 모두 해당 통제 아래로 옮겼다.

- 통제별 판정과 그 근거가 되는 증적(JSON 원본)을 매일 자동으로 남긴다.
- 조치(키 삭제, 정책 변경 등)는 하지 않는다. 권한도 읽기 전용이다. (증적 버킷 쓰기만 예외)
- 승인 절차, 인사 대조 같은 절차 영역은 "자동 점검 범위 밖"으로 표시한다.

통제별 설계표, 증적의 신뢰 수준, JSON 구조: [docs/ISMS-P_mapping.md](docs/ISMS-P_mapping.md)

> **주의: Discord 검토 입력은 데모용 임시 방식이다.**
> 실제 심사 증적으로 쓰려고 만든 것이 아니다. Discord 서명이 증명하는 것은 "어떤 Discord 계정이 이 내용을 이 시각에 제출했다"까지이고, 그 계정의 주인이 실제 검토자인지는 증명하지 못한다.
> 실제 환경에서는 검토자의 실제 신원이 확인되는 방식으로 바꿔서 설정해야 한다. 검토자가 어떤 계정으로 입력했는지, 그 신원을 어떻게 확인했는지가 기록에 남고 효력이 인정되는 방식이어야 한다. 예: IAM 또는 IAM Identity Center로 인증한 호출, 회사 SSO, SSO에 묶인 Slack 계정과 보호된 ID 대응표.

---

## 점검 항목

| ID | 점검 | ISMS-P | 등급 |
|----|------|--------|------|
| IAM-01 | 루트 계정 액세스 키 존재 | 2.5.2, 2.5.5 | 위험 (즉시 알림) |
| IAM-02 | 루트 계정 사용 | 2.5.2, 2.5.5, 2.9.5 | 위험 |
| IAM-03 | 루트 계정 MFA | 2.5.3, 2.5.5 | 위험 (즉시 알림) |
| IAM-04 | 콘솔 사용자 MFA | 2.5.3, 2.6.6, 2.10.2 | 위험 |
| IAM-05 | 장기 미사용 액세스 키 | 2.2.5, 2.5.6 | 위험 |
| IAM-06 | 액세스 키 교체 주기 | 2.5.4, 2.10.2 | 위험 |
| IAM-07 | 사용자 직접 정책 연결 | 2.5.1 | 위험 |
| IAM-08 | 계정 비밀번호 정책 | 2.5.4 | 위험 |
| IAM-09 | 장기 미사용 사용자·역할 | 2.2.5, 2.5.1, 2.5.6 | 위험 |
| IAM-10 | 장기 자격 증명(액세스 키)으로 호출하는 사용자 | 2.6.6, 2.10.2 | 권고 |
| IAM-11 | IAM 주체 소유자 태그 | 1.2.1, 2.1.3, 2.5.2 | 권고 |
| IAM-12 | 관리자급·과도한 권한 보유 주체 | 2.2.1, 2.5.1, 2.5.5, 2.10.2 | 위험 |
| IAM-13 | CloudTrail 트레일 구성 | 2.9.4 | 위험 (즉시 알림) |
| IAM-14 | MFA 강제 정책 조건 | 2.5.3, 2.6.2, 2.6.6 | 권고 |
| IAM-15 | 특수권한자 접속 위치 제한 조건 | 2.6.2, 2.6.6 | 권고 |
| IAM-16 | IAM 권한 변경 이력 수집 | 2.5.6, 2.9.5 | 정보 |
| IAM-17 | 미사용 서비스 권한 (서비스별 마지막 접근) | 2.5.1, 2.5.6 | 권고 |
| IAM-18 | 외부 계정 신뢰·외부 접근 | 2.3.4 | 위험 |
| IAM-19 | 직무 분리 위반 조합 (IAM 관리 + 로그 변조) | 2.2.2, 2.9.4 | 권고 |
| IAM-20 | 주의 IAM·STS·CloudTrail 이벤트 | 2.5.3, 2.9.5, 2.11.3 | 위험 (즉시 알림) |
| IAM-21 | KMS 키 관리 권한 보유자 | 2.7.2 | 정보 |
| IAM-22 | 점검 실행 기록과 조치 확인 | 2.11.2 | 정보 |

통제 번호의 정확한 범위와 기존 [1]~[12] 항목이 어디로 갔는지는 설계 문서 4절에 있다.

예전 점검 상세 내용: https://lee-cloud-security.notion.site/AWS-IAM-fcfe3e5df6ee4374b76ec503e2e8c62f

---

## 결과물

매 실행마다 세 가지가 남는다.

1. **증적 JSON 원본**: 통제 번호, 판정, AWS API 원본 응답, 수집 시각, 계정·리전, RequestId·CloudTrail eventID, 문서 SHA-256 해시, 직전 실행 해시. S3 Object Lock 버킷에 저장해 보존 기간 동안 지우거나 고칠 수 없다.
2. **보고서 (HTML)**: 같은 JSON으로 만든다. 요약이 먼저 나오고, 통제별 결과, 미흡 상세, 조치 확인, 통제별 증적 부록 순서다. `weasyprint`가 있으면 PDF도 만든다.
3. **Discord 알림**: 요약만 보낸다. 위험 등급 중 즉시 알림 항목이 실패하면 제목에 `[즉시 확인]`이 붙는다.

이메일(SES)은 예전처럼 환경변수가 있을 때만 보낸다.

실패하던 항목이 통과로 바뀌면 그 사이 CloudTrail 조치 이벤트(us-east-1)를 찾아 eventID를 붙인다. 못 찾으면 "근거 없음"으로 두고 주간 검토 때 검토자가 메모를 남긴다.

### 증적 검증

```bash
python -m iamcheck.verify run.json            # 문서 해시 재계산
python -m iamcheck.verify run.json prev.json  # 해시 체인까지 확인
python -m iamcheck.report run.json report.html
```

---

## 설치 및 배포

### Lambda 계층 업로드

```bash
pip install -r requirements.txt -t python/ \
  --platform manylinux2014_x86_64 --only-binary=:all: --python-version 3.12
zip -r layer.zip python
```

`layer.zip` 파일을 람다의 계층에 업로드한다.
Discord 서명 확인에 쓰는 `cryptography`는 컴파일된 라이브러리라서, Lambda와 같은 플랫폼(arm64면 `manylinux2014_aarch64`)과 파이썬 버전으로 받아야 한다.
함수 코드에는 `lambda.py`와 `iamcheck/` 폴더를 함께 올리고, 핸들러는 `lambda.lambda_handler`로 둔다.

### 증적 버킷 만들기 (먼저)

증적을 저장할 S3 버킷은 **만들 때 Object Lock을 켜는 것**을 추천한다.
이미 있는 버킷도 버전 관리를 켜면 `put-object-lock-configuration`으로 Object Lock을 켤 수 있다. 한 번 켜면 Object Lock은 끌 수 없고 버전 관리도 중지할 수 없다.

```bash
aws s3api create-bucket --bucket <버킷 이름> --object-lock-enabled-for-bucket \
  --create-bucket-configuration LocationConstraint=ap-northeast-2
```

- 보존 모드는 기본 `COMPLIANCE`, 기간은 3년(1095일)이다. COMPLIANCE는 루트도 보존 기간 안에 지울 수 없으니 처음에는 `GOVERNANCE`로 시험해 보는 것을 추천한다.
- 증적 버킷의 `s3:PutBucketPolicy`, `s3:PutLifecycleConfiguration` 권한은 관리자만 갖도록 제한한다. (버킷 정책을 바꾸면 증적 접근을 막을 수 있고, 수명 주기 규칙을 바꾸면 보존 기간이 끝나자마자 증적이 지워지게 할 수 있다)
- 버킷을 SSE-KMS로 암호화하면 역할에 그 키의 `kms:GenerateDataKey`, `kms:Decrypt` 권한을 더해야 한다.
- 버킷을 지정하지 않으면 Lambda의 `/tmp`에만 남는다. 이건 증적으로 쓸 수 없으니 시험용으로만 쓴다.

---

## 구성

새로운 역할을 만들고 인라인 정책에 policy.json의 내용을 붙여넣어 준다.
`EVIDENCE_BUCKET_NAME` 두 곳은 실제 버킷 이름으로 바꾼다.
Discord 검토 입력을 쓰면 `REVIEWER_MAP_BUCKET/REVIEWER_MAP_KEY`(대응표 위치)와 `REGION:ACCOUNT_ID:function:FUNCTION_NAME`(이 Lambda 자신)도 바꾼다. 쓰지 않으면 그 두 문(`ReadReviewerMap`, `InvokeSelfForDiscordReview`)은 지운다.
그리고 기본 설정에서 기본 역할에 새로 만든 역할을 선택한다.

메모리는 512MB, 런타임 제한은 5분을 추천한다. (서비스 마지막 접근 조회와 CloudTrail 조회 때문에 예전보다 오래 걸린다. 테스트 필수)

CloudTrail에서 **읽기 관리 이벤트까지 기록**하도록 트레일을 두면, 이 도구가 부른 조회 API도 같은 RequestId로 CloudTrail에 남아 증적의 신뢰도가 올라간다.

### 실행 방법

| 이벤트 | 하는 일 | 주기 |
|--------|---------|------|
| `{}` 또는 `{"action": "scan"}` | 점검, 증적·보고서 저장, 알림 | EventBridge 매일 |
| `{"action": "review_bundle"}` | 이번 검토 기간의 일일 JSON 해시와 근거 없는 조치 목록을 묶어 Discord로 검토 요청 | `REVIEW_CADENCE_DAYS`마다 |
| `{"action": "submit_review", "reviewer": "...", "opinion": "...", "actions": ["..."], "transition_notes": {"<finding_key>": "메모"}}` | 검토 기록 저장 (검토한 일일 JSON 해시가 함께 박힘) | 검토 때 |
| `{"action": "verify", "key": "<S3 키>"}` | 저장된 문서 해시 재확인 | 필요할 때 |
| Lambda 함수 URL로 오는 Discord 요청 | 서명 확인 후 검토 입력 폼을 열고 기록 저장 | 검토 때 (데모용) |
| `{"action": "discord_review_record", ...}` | 위 요청의 내부 비동기 처리. 서명을 다시 확인한 뒤 기록 | 자동 |

`submit_review`는 Lambda 콘솔이나 `aws lambda invoke`로 부른다. 호출한 주체(IAM)가 CloudTrail에 남으므로 검토자 확인 근거가 된다. 실제 환경에서는 이 방식이 Discord 폼보다 신원 근거가 강하다.

---

## 주간 검토 입력 (Discord, 데모용)

> **주의: Discord 검토 입력은 데모용 임시 방식이다.**
> 실제 심사 증적으로 쓰려고 만든 것이 아니다. Discord 서명이 증명하는 것은 "어떤 Discord 계정이 이 내용을 이 시각에 제출했다"까지이고, 그 계정의 주인이 실제 검토자인지는 증명하지 못한다.
> 실제 환경에서는 검토자의 실제 신원이 확인되는 방식으로 바꿔서 설정해야 한다. 검토자가 어떤 계정으로 입력했는지, 그 신원을 어떻게 확인했는지가 기록에 남고 효력이 인정되는 방식이어야 한다. 예: IAM 또는 IAM Identity Center로 인증한 호출, 회사 SSO, SSO에 묶인 Slack 계정과 보호된 ID 대응표.

검토 요청 메시지의 **검토 기록 입력** 버튼(또는 `/isms-review` 명령)을 누르면 입력 폼이 열린다.
폼 칸은 검토 일시(`2026-12-12 14:30`, `REVIEW_TIMEZONE` 기준), 조치 내역(한 줄에 하나), 검토 의견, 근거 없는 실패→통과 메모(`finding_key: 메모`) 네 개다.
제출하면 `submit_review`와 같은 검토 기록이 Object Lock 버킷에 저장되고, 결과(키와 해시)가 본인에게만 보이는 메시지로 돌아온다.

### Discord 서명이 증명하는 것과 못 하는 것

| 증명되는 것 | 증명되지 않는 것 |
|------|------|
| 요청이 Discord에서 왔고 내용이 바뀌지 않았다 (Ed25519 서명) | Discord 계정 주인이 실제 검토자 본인이다 |
| 어떤 Discord 사용자 ID가, 어느 서버·채널에서, 언제 제출했다 | 그 계정이 도용되지 않았다 (Discord 비밀번호·2단계 인증에 달림) |
| 기록에 남은 원문과 서명으로 나중에도 다시 검증된다 | 대응표가 정확하다 (대응표를 관리하는 사람에 달림) |

기록에는 Discord가 서명한 요청 원문, 서명, 서명 시각, 사용자 ID, 원문 SHA-256, 공개 키 지문, 대응표 버전·해시가 들어간다. 원문 안의 상호작용 토큰은 15분 뒤 만료된다.

### 설정

1. [Discord 개발자 포털](https://discord.com/developers/applications)에서 애플리케이션을 만들고, 봇을 검토 채널이 있는 서버에 초대한다. 애플리케이션 ID와 공개 키(Public Key)를 적어 둔다.
2. Lambda에 함수 URL을 만든다. Discord는 AWS 서명을 할 수 없으니 인증 유형은 `NONE`이고, 대신 모든 요청을 공개 키로 확인해 서명이 없거나 틀리거나 5분 넘게 지난 요청은 401로 거절한다. 서명 없는 HTTP 요청이 점검을 돌리는 일도 없다.
3. 포털의 Interactions Endpoint URL에 함수 URL을 넣는다. 저장할 때 Discord가 보내는 PING에 Lambda가 응답해야 저장된다.
4. 환경변수 `DISCORD_APPLICATION_ID`, `DISCORD_PUBLIC_KEY`, `DISCORD_GUILD_ID`를 넣는다. 버튼 달린 검토 요청을 보내려면 `DISCORD_BOT_TOKEN`, `DISCORD_REVIEW_CHANNEL_ID`도 넣는다. (사용자가 만든 채널 웹후크로는 버튼을 보낼 수 없다.) 봇 토큰은 비밀이니 Lambda 환경변수 암호화(KMS)를 켠다.
5. 버튼 대신 명령을 쓰려면 한 번만 등록한다.

```bash
DISCORD_APPLICATION_ID=... DISCORD_GUILD_ID=... DISCORD_BOT_TOKEN=... python -m iamcheck.discord register
```

### 검토자 대응표

Discord 사용자 ID를 사람과 IAM 주체에 대응시킨다. `REVIEWER_MAP_JSON`에 직접 넣거나 S3 객체(`REVIEWER_MAP_BUCKET`, `REVIEWER_MAP_KEY`)로 둔다.

```json
{"123456789012345678": {"name": "이승재", "role": "보안담당", "iam_principal": "arn:aws:iam::111122223333:user/lsj"}}
```

- `REQUIRE_REVIEWER_MAPPING=true`면 대응표에 없는 사용자는 폼을 열 수도, 제출할 수도 없다. 데모에서도 켜 두는 것을 추천한다.
- 대응표는 증적 접두어 밖, 버전 관리가 켜진 버킷에 두고 관리자만 고칠 수 있게 한다. 도구 역할은 읽기만 한다. 변경은 CloudTrail 데이터 이벤트로 남긴다.
- 기록에는 그때 쓴 대응표의 S3 버전 ID와 SHA-256이 남는다.

### 실제 환경으로 바꿀 때

Slack + SSO 방식을 다음 단계로 검토하고 있다. Slack 계정이 회사 SSO에 묶여 있으면 "누가 입력했는지"를 회사 신원 체계로 확인할 수 있다. 그 전까지 실제 증적이 필요하면 IAM(또는 IAM Identity Center)으로 인증한 사람이 `submit_review`를 직접 호출하는 방식을 쓴다.

---

## 환경변수 설정

Lambda 콘솔에서 다음 환경변수를 설정한다. 숫자 기준값은 ISMS-P가 정하지 않으므로 내부 정책에 맞춰 바꾸고, 실행 때 쓴 값은 증적 JSON에 그대로 남는다.

| 변수명 | 설명 | 기본값 |
|--------|------|--------|
| `EVIDENCE_BUCKET` | 증적 버킷 이름 (Object Lock 필요) | 없음 (`/tmp` 저장) |
| `EVIDENCE_PREFIX` | 버킷 안 경로 접두어 | `isms-p-evidence` |
| `OBJECT_LOCK_MODE` | `COMPLIANCE` 또는 `GOVERNANCE` | `COMPLIANCE` |
| `OBJECT_LOCK_RETENTION_DAYS` | 보존 일수 | `1095` |
| `DISCORD_WEBHOOK_URL` | Discord 웹훅 URL (채널 설정 > 연동 > 웹후크) | 선택 |
| `RECIPIENT_EMAIL` | 이메일 수신자 주소 | 선택 |
| `SENDER_EMAIL` | 이메일 발신자 주소 (SES에서 인증된 주소) | 선택 |
| `SES_REGION` | SES 리전 | `ap-northeast-2` |
| `HOME_REGION` | 주 리전 | Lambda 리전 |
| `IAM_EVENT_REGION` | IAM·STS·루트 이벤트가 기록되는 리전 | `us-east-1` |
| `EXTRA_LOOKUP_REGIONS` | CloudTrail을 더 조회할 리전 (쉼표 구분) | 없음 |
| `ACCESS_ANALYZER_REGIONS` | Access Analyzer를 볼 리전 (쉼표 구분) | 주 리전 |
| `REVIEW_CADENCE_DAYS` | 정기 검토 주기 (일) | `7` |
| `LOOKBACK_DAYS` | CloudTrail 조회 기간 (최대 90) | `90` |
| `EVENT_WINDOW_HOURS` | 첫 실행 때 이벤트 조회 창 (이후는 직전 실행부터) | `24` |
| `KEY_UNUSED_DAYS` | 미사용 Access Key 기준 | `30` |
| `KEY_ROTATION_DAYS` | Access Key 교체 기준 | `90` |
| `PRINCIPAL_INACTIVE_DAYS` | 미사용 사용자·역할 기준 | `90` |
| `PASSWORD_MAX_AGE_DAYS` | 비밀번호 최대 사용 기간 | `90` |
| `PASSWORD_REUSE_MIN` | 재사용 제한 최소 개수 | `1` |
| `UNUSED_SERVICE_DAYS` | 미사용 서비스 권한 기준 | `90` |
| `MAX_LAST_ACCESSED_PRINCIPALS` | 서비스 마지막 접근을 조회할 최대 주체 수 | `50` |
| `REQUIRED_TAG_KEYS` | 필수 태그 키 (쉼표 구분, 비우면 태그 존재만 확인) | 없음 |
| `ALLOWED_EXTERNAL_ACCOUNTS` | 신뢰해도 되는 외부 계정 ID (쉼표 구분) | 없음 |

Discord 검토 입력용 (데모용 임시 방식. 실제 환경에서는 실제 신원이 확인되는 방식으로 바꿔야 한다. 위 "주간 검토 입력" 참고)

| 변수명 | 설명 | 기본값 |
|--------|------|--------|
| `DISCORD_APPLICATION_ID` | Discord 애플리케이션 ID | 없음 |
| `DISCORD_PUBLIC_KEY` | 애플리케이션 공개 키 (요청 서명 확인용, 비밀 아님) | 없음 |
| `DISCORD_GUILD_ID` | 요청을 받을 서버 ID (다른 서버 요청은 거절) | 없음 |
| `DISCORD_BOT_TOKEN` | 버튼 달린 검토 요청 메시지 전송용 (비밀, KMS 암호화) | 없음 |
| `DISCORD_REVIEW_CHANNEL_ID` | 검토 요청을 보낼 채널 ID | 없음 |
| `DISCORD_MAX_SKEW_SECONDS` | 서명 시각 허용 오차 (초) | `300` |
| `DISCORD_ASYNC` | 제출을 비동기로 기록 (Discord 3초 응답 제한 대비) | `true` |
| `REVIEW_TIMEZONE` | 폼에 입력한 검토 일시의 시간대 | `Asia/Seoul` |
| `REVIEWER_MAP_JSON` | 검토자 대응표 (JSON) | 없음 |
| `REVIEWER_MAP_BUCKET`, `REVIEWER_MAP_KEY` | 또는 S3에 둔 대응표 위치 | 없음 |
| `REQUIRE_REVIEWER_MAPPING` | 대응표에 없는 사용자 거절 | `false` |

**참고:**
Discord 웹훅 URL, 봇 토큰, 메일 주소는 증적 JSON의 설정 기록에 남기지 않는다.

---

## 출력 형식

1. **증적 JSON**: `{prefix}/runs/{계정}/{YYYY}/{MM}/{DD}/...json` (Object Lock)
2. **보고서**: `{prefix}/reports/...html`, 이메일 본문
3. **검토 기록**: `{prefix}/reviews/{계정}/...json` (Object Lock)
4. **Discord 알림**: 요약 임베드, 즉시 알림 항목 강조
5. **콘솔 출력**: CloudWatch Logs에 요약

---

## 테스트

실제 AWS 계정 없이 돌아간다. (가짜 boto3 클라이언트 + moto)

```bash
pip install -r requirements-dev.txt moto
python -m pytest -q
```
