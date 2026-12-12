"""IAM 정책 분석 도우미.

GetAccountAuthorizationDetails 결과 하나로 사용자·그룹·역할의 신원 기반 정책을 펼쳐 본다.

한계(보고서와 설계표에 그대로 적는다):
- 신원 기반 정책의 Allow 만 본다. Deny 문, 권한 경계(Permissions Boundary), SCP, 리소스 정책,
  세션 정책은 평가하지 않는다. 그래서 결과는 '정책상 부여된 권한'이고 실제 유효 권한보다 넓을 수 있다.
- 조건(Condition)이 붙은 Allow 는 '조건부'로 따로 표시한다.
"""
import fnmatch
import json
from urllib.parse import unquote


def decode_document(doc):
    if doc is None:
        return {}
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        text = doc
        try:
            return json.loads(text)
        except ValueError:
            return json.loads(unquote(text))
    return {}


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def statements(doc):
    doc = decode_document(doc)
    return [s for s in _as_list(doc.get("Statement")) if isinstance(s, dict)]


def action_matches(pattern, action):
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


def stmt_allows(stmt, action):
    """Allow 문이 action 을 허용하는지 (리소스·조건은 따로 본다)."""
    if stmt.get("Effect") != "Allow":
        return False
    if "NotAction" in stmt:
        return not any(action_matches(p, action) for p in _as_list(stmt["NotAction"]))
    return any(action_matches(p, action) for p in _as_list(stmt.get("Action")))


def stmt_all_resources(stmt):
    if "NotResource" in stmt:
        return True
    return "*" in _as_list(stmt.get("Resource"))


def condition_keys(stmt):
    keys = set()
    for _op, block in (stmt.get("Condition") or {}).items():
        if isinstance(block, dict):
            keys.update(k.lower() for k in block.keys())
    return keys


class PolicyIndex:
    """authorization details 를 주체별 정책 문 목록으로 펼친다."""

    def __init__(self, authz):
        self.authz = authz or {}
        self.policies = {}
        for p in self.authz.get("Policies", []):
            default = None
            for v in p.get("PolicyVersionList", []):
                if v.get("IsDefaultVersion"):
                    default = v.get("Document")
            self.policies[p.get("Arn")] = {"name": p.get("PolicyName"), "document": decode_document(default)}
        self.groups = {g.get("GroupName"): g for g in self.authz.get("GroupDetailList", [])}

    def _managed(self, attached):
        out = []
        for a in attached or []:
            pol = self.policies.get(a.get("PolicyArn"))
            name = a.get("PolicyName") or (pol or {}).get("name")
            if pol is None:
                out.append(("managed:%s" % name, None))
                continue
            for s in statements(pol["document"]):
                out.append(("managed:%s" % name, s))
        return out

    def _inline(self, items, label):
        out = []
        for it in items or []:
            for s in statements(it.get("PolicyDocument")):
                out.append(("%s:%s" % (label, it.get("PolicyName")), s))
        return out

    def principals(self):
        """(kind, name, arn, detail, [(policy_label, stmt)]) 목록. 서비스 연결 역할은 제외."""
        result = []
        for u in self.authz.get("UserDetailList", []):
            stmts = self._inline(u.get("UserPolicyList"), "inline")
            stmts += self._managed(u.get("AttachedManagedPolicies"))
            for gname in u.get("GroupList", []) or []:
                g = self.groups.get(gname) or {}
                stmts += [("group:%s/%s" % (gname, lbl), s)
                          for lbl, s in self._inline(g.get("GroupPolicyList"), "inline")]
                stmts += [("group:%s/%s" % (gname, lbl), s)
                          for lbl, s in self._managed(g.get("AttachedManagedPolicies"))]
            result.append(("user", u.get("UserName"), u.get("Arn"), u, [x for x in stmts if x[1] is not None]))
        for r in self.authz.get("RoleDetailList", []):
            if (r.get("Path") or "").startswith("/aws-service-role/"):
                continue
            stmts = self._inline(r.get("RolePolicyList"), "inline") + self._managed(r.get("AttachedManagedPolicies"))
            result.append(("role", r.get("RoleName"), r.get("Arn"), r, [x for x in stmts if x[1] is not None]))
        return result


def grants(stmts, action, all_resources=False):
    """action 을 허용하는 (policy_label, stmt, conditional) 목록."""
    out = []
    for label, s in stmts:
        if stmt_allows(s, action) and (not all_resources or stmt_all_resources(s)):
            out.append((label, s, bool(s.get("Condition"))))
    return out


def unconditional(found):
    return [f for f in found if not f[2]]


def any_condition(stmts, keys):
    keys = {k.lower() for k in keys}
    hits = []
    for label, s in stmts:
        if condition_keys(s) & keys:
            hits.append(label)
    return sorted(set(hits))


def is_admin(stmts):
    """조건 없이 모든 리소스에 대해 모든 작업(*)을 허용하는지."""
    return bool(unconditional(grants(stmts, "zzzunlisted:ZzzAction", all_resources=True)))
