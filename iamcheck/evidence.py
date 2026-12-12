"""증적 원본(JSON) 저장·해시·검증.

- 문서 해시: 'integrity' 필드를 뺀 문서를 정규화 JSON(키 정렬, 공백 없음, UTF-8)으로 만든 뒤 SHA-256.
  누구나 같은 방법으로 다시 계산해 대조할 수 있다 (verify_document, `python -m iamcheck.verify`).
- 해시 체인: 각 실행 문서는 직전 실행 문서의 키와 해시를 담는다. 중간 문서가 빠지거나 바뀌면 체인이 끊긴다.
- 저장: S3 Object Lock 버킷에 보존 기한을 걸어 올린다. 업로드 때 ChecksumSHA256 을 함께 보내
  S3 가 받은 바이트를 스스로 검증하고, 그 체크섬을 객체에 남긴다 (HeadObject ChecksumMode=ENABLED 로 확인).
- 버킷이 설정되지 않으면 로컬 디렉터리에 저장한다 (테스트·개발용, 불변성 없음, 문서에 storage.immutable=false 로 남김).
"""
import base64
import hashlib
import json
import os
from datetime import timedelta

from .collector import canonical_json, iso


def document_hash(doc):
    body = {k: v for k, v in doc.items() if k != "integrity"}
    return hashlib.sha256(canonical_json(body)).hexdigest()


def seal(doc):
    doc["integrity"] = {
        "algorithm": "SHA-256",
        "canonicalization": "integrity 필드 제외, JSON 키 정렬, 구분자 (',', ':'), ensure_ascii=False, UTF-8",
        "content_sha256": document_hash(doc),
    }
    return doc


def verify_document(doc):
    claimed = (doc.get("integrity") or {}).get("content_sha256")
    actual = document_hash(doc)
    return {"claimed": claimed, "actual": actual, "match": bool(claimed) and claimed == actual}


def serialize(doc):
    return canonical_json(doc)


class Store:
    """S3(Object Lock) 또는 로컬 디렉터리 저장소."""

    def __init__(self, config, s3_client=None, clock=None):
        self.cfg = config
        self.s3 = s3_client
        self.clock = clock
        self.bucket = config.evidence_bucket
        self.prefix = config.evidence_prefix.strip("/")

    @property
    def immutable(self):
        return bool(self.bucket)

    # ---------- 키 ----------
    def run_key(self, account, started_at, run_id):
        ts = started_at.strftime("%Y%m%dT%H%M%SZ")
        return "%s/runs/%s/%s/%s_%s.json" % (self.prefix, account, started_at.strftime("%Y/%m/%d"), ts, run_id)

    def review_key(self, account, period_end, review_id):
        return "%s/reviews/%s/%s_%s.json" % (self.prefix, account, period_end.strftime("%Y%m%dT%H%M%SZ"), review_id)

    def report_key(self, run_key):
        return run_key.replace("/runs/", "/reports/").replace(".json", ".html")

    # ---------- 쓰기 ----------
    def put(self, key, body, content_type, now):
        digest = hashlib.sha256(body).digest()
        info = {"key": key, "bytes_sha256": digest.hex(), "immutable": self.immutable}
        if self.bucket:
            retain = now + timedelta(days=self.cfg.object_lock_retention_days)
            resp = self.s3.put_object(
                Bucket=self.bucket, Key=key, Body=body, ContentType=content_type,
                ChecksumAlgorithm="SHA256",
                ChecksumSHA256=base64.b64encode(digest).decode("ascii"),
                ObjectLockMode=self.cfg.object_lock_mode,
                ObjectLockRetainUntilDate=retain,
            )
            info.update({"bucket": self.bucket, "version_id": resp.get("VersionId"), "etag": resp.get("ETag"),
                         "object_lock_mode": self.cfg.object_lock_mode, "retain_until": iso(retain),
                         "s3_checksum_sha256": resp.get("ChecksumSHA256")})
        else:
            path = os.path.join(self.cfg.local_evidence_dir, key)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(body)
            info.update({"path": path})
        return info

    def put_json(self, key, doc, now):
        return self.put(key, serialize(doc), "application/json", now)

    # ---------- 읽기 ----------
    def get_bytes(self, key):
        if self.bucket:
            return self.s3.get_object(Bucket=self.bucket, Key=key)["Body"].read()
        with open(os.path.join(self.cfg.local_evidence_dir, key), "rb") as f:
            return f.read()

    def exists(self, key):
        if self.bucket:
            try:
                self.s3.head_object(Bucket=self.bucket, Key=key)
                return True
            except Exception as e:
                code = str(getattr(e, "response", {}).get("Error", {}).get("Code", ""))
                if code in ("404", "NoSuchKey", "NotFound"):
                    return False
                raise
        return os.path.exists(os.path.join(self.cfg.local_evidence_dir, key))

    def get_json(self, key):
        return json.loads(self.get_bytes(key).decode("utf-8"))

    def list_keys(self, prefix):
        if self.bucket:
            keys, token = [], None
            while True:
                kw = {"Bucket": self.bucket, "Prefix": prefix}
                if token:
                    kw["ContinuationToken"] = token
                resp = self.s3.list_objects_v2(**kw)
                keys += [o["Key"] for o in resp.get("Contents", [])]
                token = resp.get("NextContinuationToken")
                if not resp.get("IsTruncated"):
                    break
            return sorted(keys)
        base = os.path.join(self.cfg.local_evidence_dir, prefix)
        root = os.path.dirname(base) if not os.path.isdir(base) else base
        out = []
        if not os.path.isdir(root):
            return out
        for dirpath, _, files in os.walk(root):
            for f in files:
                full = os.path.join(dirpath, f)
                rel = os.path.relpath(full, self.cfg.local_evidence_dir).replace(os.sep, "/")
                if rel.startswith(prefix):
                    out.append(rel)
        return sorted(out)

    # ---------- 실행 문서 찾기 ----------
    def runs_between(self, account, start, end):
        """[start, end) 사이에 시작한 실행 문서 키 (날짜 폴더 단위로 나열)."""
        keys, day = [], start.date()
        while day <= end.date():
            prefix = "%s/runs/%s/%s/" % (self.prefix, account, day.strftime("%Y/%m/%d"))
            keys += [k for k in self.list_keys(prefix) if k.endswith(".json")]
            day += timedelta(days=1)
        lo = start.strftime("%Y%m%dT%H%M%SZ")
        hi = end.strftime("%Y%m%dT%H%M%SZ")
        return [k for k in keys if lo <= k.rsplit("/", 1)[-1][:16] < hi]

    def latest_run_before(self, account, when, search_days=40):
        keys = self.runs_between(account, when - timedelta(days=search_days), when)
        return keys[-1] if keys else None

    def latest_review(self, account):
        keys = [k for k in self.list_keys("%s/reviews/%s/" % (self.prefix, account)) if k.endswith(".json")]
        return keys[-1] if keys else None
