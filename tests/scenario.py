"""점검 대상 계정 시나리오 (가짜). 일부러 여러 통제를 어기도록 만들었다."""
import csv
import io
import json
from datetime import timedelta

from .fakes import FakeAWS, client_error, dt

ACCOUNT = "111122223333"
NOW = dt("2026-12-12T00:00:00")

CR_COLS = ["user", "arn", "user_creation_time", "password_enabled", "password_last_used", "password_last_changed",
           "password_next_rotation", "mfa_active",
           "access_key_1_active", "access_key_1_last_rotated", "access_key_1_last_used_date",
           "access_key_1_last_used_region", "access_key_1_last_used_service",
           "access_key_2_active", "access_key_2_last_rotated", "access_key_2_last_used_date",
           "access_key_2_last_used_region", "access_key_2_last_used_service",
           "cert_1_active", "cert_1_last_rotated", "cert_2_active", "cert_2_last_rotated"]


def ago(days):
    return (NOW - timedelta(days=days)).isoformat()


def cr_row(user, **kw):
    row = {c: "N/A" for c in CR_COLS}
    row.update({"user": user, "arn": "arn:aws:iam::%s:user/%s" % (ACCOUNT, user), "password_enabled": "false",
                "mfa_active": "false", "access_key_1_active": "false", "access_key_2_active": "false",
                "cert_1_active": "false", "cert_2_active": "false", "user_creation_time": ago(400)})
    row.update(kw)
    return row


ADMIN_DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
FORCE_MFA_DOC = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Deny", "NotAction": ["iam:*"], "Resource": "*",
     "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}}]}
READ_DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:Get*"], "Resource": "*"}]}
TRAIL_ADMIN_DOC = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["iam:Put*", "iam:Attach*"], "Resource": "*"},
    {"Effect": "Allow", "Action": ["cloudtrail:StopLogging", "kms:ScheduleKeyDeletion"], "Resource": "*"}]}


class State:
    def __init__(self):
        self.root_mfa = 0
        self.root_keys = 1
        self.alice_mfa = "false"
        self.password_policy = {"MinimumPasswordLength": 8, "RequireNumbers": True,
                                "RequireLowercaseCharacters": True, "MaxPasswordAge": 180}
        self.trail_validation = False
        self.events = []   # dict(event_name, region, time, identity_type, user, params, response)
        self.analyzers = []


def credential_rows(st):
    root = cr_row("<root_account>", arn="arn:aws:iam::%s:root" % ACCOUNT, password_enabled="not_supported",
                  password_last_used=ago(3), mfa_active="true" if st.root_mfa else "false",
                  access_key_1_active="true" if st.root_keys else "false", access_key_1_last_rotated=ago(500))
    alice = cr_row("alice", password_enabled="true", password_last_used=ago(5), password_last_changed=ago(200),
                   mfa_active=st.alice_mfa, access_key_1_active="true", access_key_1_last_rotated=ago(150),
                   access_key_1_last_used_date=ago(60), access_key_1_last_used_service="s3")
    bob = cr_row("bob", password_enabled="true", password_last_used=ago(1), password_last_changed=ago(10),
                 mfa_active="true")
    ci = cr_row("ci-bot", access_key_1_active="true", access_key_1_last_rotated=ago(20),
                access_key_1_last_used_date=ago(1), access_key_1_last_used_service="ecr")
    ghost = cr_row("ghost", user_creation_time=ago(300))
    return [root, alice, bob, ci, ghost]


def csv_bytes(rows):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CR_COLS)
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue().encode("utf-8")


def authz(st):
    users = [
        {"UserName": "alice", "Arn": "arn:aws:iam::%s:user/alice" % ACCOUNT, "CreateDate": NOW - timedelta(days=400),
         "UserPolicyList": [], "GroupList": [], "Tags": [],
         "AttachedManagedPolicies": [{"PolicyName": "AdministratorAccess",
                                      "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]},
        {"UserName": "bob", "Arn": "arn:aws:iam::%s:user/bob" % ACCOUNT, "CreateDate": NOW - timedelta(days=400),
         "UserPolicyList": [], "GroupList": ["devs"], "AttachedManagedPolicies": [],
         "Tags": [{"Key": "Owner", "Value": "bob"}]},
        {"UserName": "ci-bot", "Arn": "arn:aws:iam::%s:user/ci-bot" % ACCOUNT, "CreateDate": NOW - timedelta(days=400),
         "UserPolicyList": [{"PolicyName": "ci", "PolicyDocument": json.dumps(TRAIL_ADMIN_DOC)}], "GroupList": [],
         "AttachedManagedPolicies": [], "Tags": [{"Key": "Owner", "Value": "platform"}]},
        {"UserName": "ghost", "Arn": "arn:aws:iam::%s:user/ghost" % ACCOUNT, "CreateDate": NOW - timedelta(days=300),
         "UserPolicyList": [], "GroupList": [], "AttachedManagedPolicies": [], "Tags": [{"Key": "Owner", "Value": "x"}]},
    ]
    groups = [{"GroupName": "devs", "Arn": "arn:aws:iam::%s:group/devs" % ACCOUNT,
               "GroupPolicyList": [{"PolicyName": "force-mfa", "PolicyDocument": FORCE_MFA_DOC}],
               "AttachedManagedPolicies": [{"PolicyName": "ReadS3", "PolicyArn": "arn:aws:iam::%s:policy/ReadS3" % ACCOUNT}]}]
    roles = [
        {"RoleName": "vendor-admin", "Arn": "arn:aws:iam::%s:role/vendor-admin" % ACCOUNT, "Path": "/",
         "CreateDate": NOW - timedelta(days=500), "RoleLastUsed": {"LastUsedDate": NOW - timedelta(days=2)},
         "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
             {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "sts:AssumeRole"}]},
         "RolePolicyList": [], "Tags": [{"Key": "Owner", "Value": "vendor"}],
         "AttachedManagedPolicies": [{"PolicyName": "AdministratorAccess",
                                      "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]},
        {"RoleName": "old-role", "Arn": "arn:aws:iam::%s:role/old-role" % ACCOUNT, "Path": "/",
         "CreateDate": NOW - timedelta(days=500), "RoleLastUsed": {"LastUsedDate": NOW - timedelta(days=200)},
         "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
             {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
         "RolePolicyList": [], "AttachedManagedPolicies": [], "Tags": []},
        {"RoleName": "AWSServiceRoleForSupport", "Arn": "arn:aws:iam::%s:role/aws-service-role/x" % ACCOUNT,
         "Path": "/aws-service-role/support.amazonaws.com/", "CreateDate": NOW - timedelta(days=900),
         "AssumeRolePolicyDocument": {}, "RolePolicyList": [], "AttachedManagedPolicies": [], "Tags": []},
    ]
    policies = [
        {"PolicyName": "AdministratorAccess", "Arn": "arn:aws:iam::aws:policy/AdministratorAccess",
         "DefaultVersionId": "v1", "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True, "Document": ADMIN_DOC}]},
        {"PolicyName": "ReadS3", "Arn": "arn:aws:iam::%s:policy/ReadS3" % ACCOUNT, "DefaultVersionId": "v2",
         "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": False, "Document": ADMIN_DOC},
                               {"VersionId": "v2", "IsDefaultVersion": True, "Document": READ_DOC}]},
    ]
    return {"UserDetailList": users, "GroupDetailList": groups, "RoleDetailList": roles, "Policies": policies,
            "IsTruncated": False}


def build(st=None):
    st = st or State()
    aws = FakeAWS()
    aws.state = st
    aws.on("sts", "get_caller_identity", lambda region: {
        "Account": ACCOUNT, "Arn": "arn:aws:sts::%s:assumed-role/iam-check/fn" % ACCOUNT, "UserId": "AROA:fn"})
    aws.on("iam", "get_account_summary", lambda region: {"SummaryMap": {
        "AccountMFAEnabled": st.root_mfa, "AccountAccessKeysPresent": st.root_keys, "Users": 4}})

    def pp(region):
        if st.password_policy is None:
            raise client_error("NoSuchEntity", "no policy", "GetAccountPasswordPolicy")
        return {"PasswordPolicy": st.password_policy}
    aws.on("iam", "get_account_password_policy", pp)
    aws.on("iam", "generate_credential_report", lambda region: {"State": "COMPLETE"})
    aws.on("iam", "get_credential_report", lambda region: {
        "Content": csv_bytes(credential_rows(st)), "ReportFormat": "text/csv", "GeneratedTime": NOW})
    aws.on("iam", "get_account_authorization_details", lambda region, **kw: authz(st))
    jobs = {}

    def gen(region, Arn, **kw):
        jid = "job-%d" % (len(jobs) + 1)
        jobs[jid] = Arn
        return {"JobId": jid}

    def get_job(region, JobId, **kw):
        arn = jobs[JobId]
        services = [{"ServiceName": "Amazon S3", "ServiceNamespace": "s3", "LastAuthenticated": NOW - timedelta(days=3)}]
        if arn.endswith("/alice"):
            services.append({"ServiceName": "Amazon EC2", "ServiceNamespace": "ec2"})
        return {"JobStatus": "COMPLETED", "JobCreationDate": NOW, "ServicesLastAccessed": services}
    aws.on("iam", "generate_service_last_accessed_details", gen)
    aws.on("iam", "get_service_last_accessed_details", get_job)

    trail_arn = "arn:aws:cloudtrail:ap-northeast-2:%s:trail/main" % ACCOUNT
    aws.on("cloudtrail", "describe_trails", lambda region, **kw: {"trailList": [
        {"Name": "main", "TrailARN": trail_arn, "HomeRegion": "ap-northeast-2", "IsMultiRegionTrail": True,
         "IncludeGlobalServiceEvents": True, "LogFileValidationEnabled": st.trail_validation, "S3BucketName": "trail"}]})
    aws.on("cloudtrail", "get_trail_status", lambda region, **kw: {"IsLogging": True})
    aws.on("cloudtrail", "get_event_selectors", lambda region, **kw: {
        "TrailARN": trail_arn, "EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]})

    def lookup(region, LookupAttributes, StartTime=None, EndTime=None, MaxResults=None, NextToken=None):
        attr = LookupAttributes[0]
        out = []
        for i, ev in enumerate(st.events):
            if ev["region"] != region:
                continue
            if StartTime and ev["time"] < StartTime:
                continue
            if EndTime and ev["time"] > EndTime:
                continue
            if attr["AttributeKey"] == "EventName" and ev["name"] != attr["AttributeValue"]:
                continue
            if attr["AttributeKey"] == "Username" and ev.get("username") != attr["AttributeValue"]:
                continue
            detail = {"eventID": ev["id"], "userIdentity": {"type": ev.get("identity", "IAMUser"),
                                                            "arn": ev.get("arn")},
                      "requestParameters": ev.get("params"), "responseElements": ev.get("response"),
                      "sourceIPAddress": "203.0.113.10", "requestID": "ct-%s" % ev["id"]}
            out.append({"EventId": ev["id"], "EventName": ev["name"], "EventTime": ev["time"],
                        "EventSource": "iam.amazonaws.com", "Username": ev.get("username"),
                        "Resources": ev.get("resources", []), "CloudTrailEvent": json.dumps(detail)})
        return {"Events": out}
    aws.on("cloudtrail", "lookup_events", lookup)
    aws.on("accessanalyzer", "list_analyzers", lambda region, **kw: {"analyzers": st.analyzers})
    aws.on("accessanalyzer", "list_findings", lambda region, **kw: {"findings": [
        {"id": "f-1", "resource": "arn:aws:s3:::public-bucket", "resourceType": "AWS::S3::Bucket",
         "principal": {"AWS": "*"}, "status": "ACTIVE"}]})
    return aws, st
