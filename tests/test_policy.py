import json
from urllib.parse import quote

from iamcheck import policy as pol


def test_decode_url_encoded():
    doc = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
    assert pol.decode_document(quote(json.dumps(doc))) == doc


def test_admin_detection_and_notaction():
    admin = [("p", {"Effect": "Allow", "Action": "*", "Resource": "*"})]
    notaction = [("p", {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})]
    s3only = [("p", {"Effect": "Allow", "Action": "s3:*", "Resource": "*"})]
    assert pol.is_admin(admin)
    assert pol.is_admin(notaction)          # NotAction Allow 는 사실상 관리자
    assert not pol.is_admin(s3only)
    assert not pol.grants(notaction, "iam:CreateUser")


def test_conditional_grants_marked():
    s = [("p", {"Effect": "Allow", "Action": "*", "Resource": "*",
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}})]
    assert pol.grants(s, "iam:CreateUser")[0][2] is True
    assert not pol.unconditional(pol.grants(s, "iam:CreateUser"))
    assert pol.any_condition(s, ["aws:multifactorauthpresent"]) == ["p"]


def test_wildcard_action_patterns():
    s = [("p", {"Effect": "Allow", "Action": ["iam:Put*", "cloudtrail:Stop*"], "Resource": "*"})]
    assert pol.grants(s, "iam:PutUserPolicy")
    assert pol.grants(s, "cloudtrail:StopLogging")
    assert not pol.grants(s, "iam:CreateUser")


def test_service_linked_roles_skipped():
    idx = pol.PolicyIndex({"RoleDetailList": [{"RoleName": "x", "Path": "/aws-service-role/a/"},
                                              {"RoleName": "y", "Path": "/"}]})
    assert [p[1] for p in idx.principals()] == ["y"]
