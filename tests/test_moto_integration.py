"""moto(가짜 AWS, 로컬 메모리)로 실제 boto3 응답 형식과 Lambda 핸들러 전체 흐름을 확인한다.
실제 AWS 계정에는 아무것도 만들지 않는다."""
import importlib
import json

import pytest

moto = pytest.importorskip("moto")
boto3 = pytest.importorskip("boto3")


@pytest.fixture
def env(monkeypatch, tmp_path):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": "us-east-1",
                 "AWS_REGION": "us-east-1", "HOME_REGION": "us-east-1", "EVIDENCE_BUCKET": "evidence-test",
                 "ACCESS_ANALYZER_REGIONS": "us-east-1", "LAST_ACCESSED_POLL_SECONDS": "0",
                 "LOCAL_EVIDENCE_DIR": str(tmp_path)}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)


def test_lambda_scan_end_to_end_with_moto(env):
    from moto import mock_aws
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="evidence-test", ObjectLockEnabledForBucket=True)
        iam = boto3.client("iam", region_name="us-east-1")
        iam.create_user(UserName="alice")
        iam.create_login_profile(UserName="alice", Password="Passw0rd!Passw0rd")
        iam.create_access_key(UserName="alice")
        arn = iam.create_policy(PolicyName="Admin", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"}]}))["Policy"]["Arn"]
        iam.attach_user_policy(UserName="alice", PolicyArn=arn)
        iam.put_user_policy(UserName="alice", PolicyName="inline",
                            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
                                {"Effect": "Allow", "Action": "cloudtrail:StopLogging", "Resource": "*"}]}))

        handler = importlib.import_module("lambda")
        res = handler.lambda_handler({"action": "scan", "source": "aws.events"}, None)
        body = res["body"]
        assert res["statusCode"] == 200
        obj = s3.get_object(Bucket="evidence-test", Key=body["run_key"])
        doc = json.loads(obj["Body"].read())
        from iamcheck.evidence import verify_document
        assert verify_document(doc)["match"]
        assert doc["integrity"]["content_sha256"] == body["content_sha256"]
        checks = {c["check_id"]: c for c in doc["checks"]}
        # 실제 boto3 응답 형식(정책 문서 디코딩, 자격 증명 보고서 CSV)으로 판정이 나온다
        assert checks["IAM-04"]["status"] == "FAIL"
        assert checks["IAM-07"]["status"] == "FAIL"
        assert any(f["key"] == "user:alice" for f in checks["IAM-12"]["findings"])
        assert any(f["key"] == "user:alice" for f in checks["IAM-19"]["findings"])
        # 보고서도 버킷에 저장
        rep = s3.get_object(Bucket="evidence-test", Key=body["report_key"])["Body"].read().decode()
        assert body["content_sha256"] in rep
        # Object Lock 보존 설정이 걸렸다
        head = s3.head_object(Bucket="evidence-test", Key=body["run_key"])
        assert head["ObjectLockMode"] == "COMPLIANCE" and head["ObjectLockRetainUntilDate"]

        # 검토 기록
        r = handler.lambda_handler({"action": "submit_review", "reviewer": "tester", "opinion": "확인"}, None)
        assert r["body"]["runs_reviewed"] == 1 and r["body"]["all_runs_hash_verified"]
        v = handler.lambda_handler({"action": "verify", "key": body["run_key"]}, None)
        assert v["body"]["match"]
