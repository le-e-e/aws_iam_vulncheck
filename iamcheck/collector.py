"""AWS API 호출 수집기.

모든 점검은 이 수집기를 거쳐 AWS를 읽는다. 호출 하나하나가 '원천 증적(source)'으로 기록된다.

- 어떤 API를 어떤 파라미터로, 어느 리전에서, 언제 불렀는지
- AWS가 돌려준 RequestId (CloudTrail 이 읽기 관리 이벤트를 기록하도록 설정돼 있으면
  같은 requestID 가 CloudTrail 에도 남아, 이 호출이 실제로 그 시각에 있었다는 것을 AWS 쪽 기록으로 대조할 수 있다)
- 원본 응답 전체와 그 SHA-256

같은 호출은 한 번만 하고(캐시), 여러 점검이 같은 원천 증적을 가리킨다.
"""
import base64
import csv
import hashlib
import io
import json
import time
from datetime import datetime, timezone, date

from botocore.exceptions import ClientError

try:  # Lambda 런타임에는 botocore 가 있다
    from botocore.config import Config as BotoConfig
except Exception:  # pragma: no cover
    BotoConfig = None


def utcnow():
    return datetime.now(timezone.utc)


def iso(dt):
    if dt is None:
        return None
    if isinstance(dt, datetime):
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(dt, date):
        return dt.isoformat()
    return str(dt)


def to_jsonable(obj):
    """boto3 응답을 JSON 으로 바꾼다 (datetime → ISO8601 UTC, bytes → base64)."""
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [to_jsonable(v) for v in obj]
    if isinstance(obj, (datetime, date)):
        return iso(obj)
    if isinstance(obj, (bytes, bytearray)):
        return {"__bytes_base64__": base64.b64encode(bytes(obj)).decode("ascii")}
    return obj


def canonical_json(obj):
    """해시 계산용 정규화 JSON: 키 정렬, 공백 없음, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data):
    if not isinstance(data, (bytes, bytearray)):
        data = canonical_json(data)
    return hashlib.sha256(data).hexdigest()


class Collector:
    """boto3 호출을 감싸 원천 증적을 쌓는다."""

    def __init__(self, session=None, client_factory=None, home_region="ap-northeast-2", clock=utcnow):
        self._session = session
        self._client_factory = client_factory
        self._clients = {}
        self.home_region = home_region
        self.clock = clock
        self.sources = []          # 기록 순서 유지
        self._cache = {}           # (service, region, op, params) -> source
        self.errors = []

    # ---------- 클라이언트 ----------
    def client(self, service, region=None):
        region = region or self.home_region
        key = (service, region)
        if key not in self._clients:
            if self._client_factory is not None:
                self._clients[key] = self._client_factory(service, region)
            else:
                import boto3
                session = self._session or boto3.session.Session()
                kwargs = {"region_name": region}
                if BotoConfig is not None:
                    kwargs["config"] = BotoConfig(retries={"max_attempts": 10, "mode": "adaptive"})
                self._clients[key] = session.client(service, **kwargs)
        return self._clients[key]

    # ---------- 호출 ----------
    def call(self, service, operation, region=None, cache=True, **params):
        """API 한 번 호출. 결과는 source dict (response 포함). 실패해도 source 로 남긴다."""
        region = region or self.home_region
        cache_key = (service, region, operation, json.dumps(to_jsonable(params), sort_keys=True))
        if cache and cache_key in self._cache:
            return self._cache[cache_key]

        source_id = "S%04d" % (len(self.sources) + 1)
        called_at = self.clock()
        record = {
            "source_id": source_id,
            "provenance": "aws_api",
            "trust": "A",
            "service": service,
            "operation": operation,
            "region": region,
            "params": to_jsonable(params),
            "called_at": iso(called_at),
            "request_id": None,
            "http_status": None,
            "response": None,
            "response_sha256": None,
            "error": None,
        }
        try:
            fn = getattr(self.client(service, region), operation)
            resp = fn(**params)
            meta = (resp or {}).get("ResponseMetadata", {}) if isinstance(resp, dict) else {}
            record["request_id"] = meta.get("RequestId")
            record["http_status"] = meta.get("HTTPStatusCode")
            body = {k: v for k, v in (resp or {}).items() if k != "ResponseMetadata"}
            record["response"] = to_jsonable(body)
        except ClientError as e:
            err = e.response.get("Error", {})
            meta = e.response.get("ResponseMetadata", {})
            record["request_id"] = meta.get("RequestId")
            record["http_status"] = meta.get("HTTPStatusCode")
            record["error"] = {"code": err.get("Code"), "message": err.get("Message")}
        except Exception as e:  # 네트워크 등
            record["error"] = {"code": type(e).__name__, "message": str(e)}
        if record["response"] is not None:
            record["response_sha256"] = sha256_hex(record["response"])
        self.sources.append(record)
        if cache:
            self._cache[cache_key] = record
        return record

    def paginate(self, service, operation, result_key, token_in, token_out, region=None,
                 max_pages=1000, **params):
        """페이지 단위로 호출하고, 모든 페이지의 source 와 합친 결과를 돌려준다."""
        items, sources = [], []
        token = None
        for _ in range(max_pages):
            p = dict(params)
            if token:
                p[token_in] = token
            src = self.call(service, operation, region=region, **p)
            sources.append(src)
            if src["error"]:
                break
            resp = src["response"] or {}
            items.extend(resp.get(result_key, []) or [])
            token = resp.get(token_out)
            if not token:
                break
        return items, sources

    # ---------- 자주 쓰는 원천 ----------
    def caller_identity(self):
        return self.call("sts", "get_caller_identity")

    def account_summary(self):
        return self.call("iam", "get_account_summary")

    def password_policy(self):
        return self.call("iam", "get_account_password_policy")

    def authorization_details(self):
        """GetAccountAuthorizationDetails 전체 (사용자·그룹·역할·관리형 정책). 정책 문서는 디코딩된 dict."""
        if "_authz" in self._cache:
            return self._cache["_authz"]
        merged = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
        sources = []
        marker = None
        while True:
            p = {"Filter": ["User", "Role", "Group", "LocalManagedPolicy", "AWSManagedPolicy"]}
            if marker:
                p["Marker"] = marker
            src = self.call("iam", "get_account_authorization_details", **p)
            sources.append(src)
            if src["error"]:
                break
            resp = src["response"] or {}
            for k in merged:
                merged[k].extend(resp.get(k, []) or [])
            if resp.get("IsTruncated") and resp.get("Marker"):
                marker = resp["Marker"]
            else:
                break
        result = (merged, sources)
        self._cache["_authz"] = result
        return result

    def credential_report(self, wait_seconds=30, sleep=time.sleep):
        """자격 증명 보고서. 생성 요청 후 받아서 CSV 를 행 목록으로 푼다.

        보고서 본문(CSV)은 source.response.Content 에 base64 로 그대로 남고,
        행 목록은 그 CSV 에서 다시 만든 것이다. GeneratedTime 은 AWS 가 보고서를 만든 시각이다.
        """
        if "_cred" in self._cache:
            return self._cache["_cred"]
        sources = []
        gen = None
        for _ in range(max(1, wait_seconds // 2)):
            gen = self.call("iam", "generate_credential_report", cache=False)
            sources.append(gen)
            state = (gen["response"] or {}).get("State")
            if gen["error"] or state == "COMPLETE":
                break
            sleep(2)
        get = self.call("iam", "get_credential_report", cache=False)
        sources.append(get)
        rows = []
        generated = None
        if not get["error"]:
            content = (get["response"] or {}).get("Content")
            raw = base64.b64decode(content["__bytes_base64__"]) if isinstance(content, dict) else (content or b"")
            if isinstance(raw, str):
                raw = raw.encode("utf-8")
            rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8"))))
            generated = (get["response"] or {}).get("GeneratedTime")
            get["derived"] = {"csv_sha256": hashlib.sha256(raw).hexdigest(), "rows": len(rows)}
        result = (rows, generated, sources)
        self._cache["_cred"] = result
        return result

    def lookup_events(self, region, event_name=None, start=None, end=None, max_pages=20,
                      attribute_key="EventName", attribute_value=None):
        """CloudTrail LookupEvents (관리 이벤트, 최근 90일, 리전별).

        결과 이벤트는 eventID 를 갖는다. 감사인은 CloudTrail 콘솔의 이벤트 기록이나
        S3 트레일 로그(로그 파일 무결성 검증 digest 와 함께)에서 같은 eventID 를 찾아 대조할 수 있다.
        """
        params = {"LookupAttributes": [{"AttributeKey": attribute_key,
                                        "AttributeValue": attribute_value or event_name}]}
        if start:
            params["StartTime"] = start
        if end:
            params["EndTime"] = end
        params["MaxResults"] = 50
        events, sources = self.paginate("cloudtrail", "lookup_events", "Events", "NextToken", "NextToken",
                                        region=region, max_pages=max_pages, **params)
        parsed = []
        for ev in events:
            detail = ev.get("CloudTrailEvent")
            try:
                detail = json.loads(detail) if isinstance(detail, str) else (detail or {})
            except ValueError:
                detail = {}
            parsed.append({
                "event_id": ev.get("EventId"),
                "event_name": ev.get("EventName"),
                "event_time": ev.get("EventTime"),
                "event_source": ev.get("EventSource"),
                "username": ev.get("Username"),
                "region": region,
                "resources": ev.get("Resources", []),
                "user_identity_type": (detail.get("userIdentity") or {}).get("type"),
                "user_arn": (detail.get("userIdentity") or {}).get("arn"),
                "source_ip": detail.get("sourceIPAddress"),
                "request_parameters": detail.get("requestParameters"),
                "response_elements": detail.get("responseElements"),
                "error_code": detail.get("errorCode"),
                "request_id": detail.get("requestID"),
            })
        truncated = bool(sources and not sources[-1]["error"]
                         and (sources[-1]["response"] or {}).get("NextToken"))
        return parsed, sources, truncated
