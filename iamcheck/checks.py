"""점검 구현. 각 점검은 CheckContext 를 받아 결과 dict 를 돌려준다.

결과 dict
- status: PASS(양호) / FAIL(미흡) / INFO(증적 수집, 판정 없음) / ERROR(점검 불가)
- summary: 한 줄 요약
- findings: [{key, resource, message, data}]  key 는 실행 사이에 같은 대상을 가리키는 고정 값
- sources: 판정에 쓴 원천 증적 source_id 목록
- events: 근거 CloudTrail eventID 목록
- thresholds: 판정에 쓴 기준값
- limits: 판정의 한계 (페이지 상한에 걸림 등)
"""
import time
from datetime import datetime, timedelta, timezone

from . import policy as pol
from . import registry
from .collector import iso

NA = {"N/A", "no_information", "not_supported", "", None}


def parse_ts(v):
    if v in NA:
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


def days_since(now, ts):
    ts = parse_ts(ts)
    return None if ts is None else (now - ts).days


class CheckContext:
    def __init__(self, collector, config, now=None, previous_run_time=None, sleep=time.sleep):
        self.c = collector
        self.cfg = config
        self.now = now or datetime.now(timezone.utc)
        self.previous_run_time = parse_ts(previous_run_time)
        self.sleep = sleep
        self._index = None
        self._account = None

    # 공용 원천
    def account_id(self):
        if self._account is None:
            src = self.c.caller_identity()
            self._account = ((src["response"] or {}).get("Account"), src)
        return self._account

    def cred(self):
        return self.c.credential_report(sleep=self.sleep)

    def authz(self):
        return self.c.authorization_details()

    def index(self):
        if self._index is None:
            self._index = pol.PolicyIndex(self.authz()[0])
        return self._index

    def event_window(self):
        """직전 실행 이후 ~ 지금. 직전 실행이 없으면 event_window_hours. 최대 lookback_days."""
        floor = self.now - timedelta(days=self.cfg.lookback_days)
        start = self.previous_run_time or (self.now - timedelta(hours=self.cfg.event_window_hours))
        return max(start, floor), self.now


def ids(sources):
    return [s["source_id"] for s in sources if s]


def first_error(sources):
    for s in sources:
        if s and s.get("error"):
            return s["error"]
    return None


def out(status, summary, findings=None, sources=None, events=None, thresholds=None, limits=None, data=None):
    return {
        "status": status,
        "summary": summary,
        "findings": findings or [],
        "sources": ids(sources or []),
        "events": sorted(set(events or [])),
        "thresholds": thresholds or {},
        "limits": limits or [],
        "data": data or {},
    }


def err(summary, sources, e):
    return out("ERROR", "%s: %s" % (summary, (e or {}).get("code")), sources=sources,
               limits=["API 오류: %s %s" % ((e or {}).get("code"), (e or {}).get("message"))])


def finding(key, resource, message, **data):
    return {"key": key, "resource": resource, "message": message, "data": data}


def cr_users(rows):
    return [r for r in rows if r.get("user") != "<root_account>"]


def cr_root(rows):
    for r in rows:
        if r.get("user") == "<root_account>":
            return r
    return {}


def active_keys(row):
    keys = []
    for n in ("1", "2"):
        if row.get("access_key_%s_active" % n) == "true":
            keys.append({
                "slot": n,
                "last_rotated": row.get("access_key_%s_last_rotated" % n),
                "last_used": row.get("access_key_%s_last_used_date" % n),
                "last_used_service": row.get("access_key_%s_last_used_service" % n),
            })
    return keys


def _cred_or_error(ctx, label):
    rows, generated, sources = ctx.cred()
    e = first_error(sources[-1:])
    return rows, generated, sources, e


# ---------------------------------------------------------------------------
# IAM-01 루트 액세스 키
# ---------------------------------------------------------------------------
def check_root_access_key(ctx):
    summ = ctx.c.account_summary()
    rows, generated, csrc, cerr = _cred_or_error(ctx, "IAM-01")
    if summ["error"] and cerr:
        return err("루트 키 확인 불가", [summ] + csrc, summ["error"])
    present = (summ["response"] or {}).get("SummaryMap", {}).get("AccountAccessKeysPresent")
    root = cr_root(rows)
    cr_active = [k for k in ("1", "2") if root.get("access_key_%s_active" % k) == "true"]
    findings = []
    if (present or 0) > 0 or cr_active:
        findings.append(finding("root:access-key", "<root_account>", "루트 계정에 활성 액세스 키가 있음",
                                account_access_keys_present=present, active_slots=cr_active))
    status = "FAIL" if findings else "PASS"
    return out(status, "루트 액세스 키 %s" % ("있음" if findings else "없음"), findings, [summ] + csrc[-1:],
               data={"credential_report_generated": generated})


# ---------------------------------------------------------------------------
# IAM-02 루트 사용
# ---------------------------------------------------------------------------
def check_root_usage(ctx):
    rows, generated, csrc, cerr = _cred_or_error(ctx, "IAM-02")
    lookback = ctx.cfg.lookback_days
    findings, events, sources, limits = [], [], list(csrc[-1:]), []
    root = cr_root(rows)
    for col in ("password_last_used", "access_key_1_last_used_date", "access_key_2_last_used_date"):
        d = days_since(ctx.now, root.get(col))
        if d is not None and d <= lookback:
            findings.append(finding("root:%s" % col, "<root_account>",
                                    "자격 증명 보고서상 루트 사용 (%s, %d일 전)" % (col, d), column=col, value=root.get(col)))
    start = ctx.now - timedelta(days=lookback)
    for region in ctx.cfg.lookup_regions():
        evs, src, truncated = ctx.c.lookup_events(region, attribute_key="Username", attribute_value="root",
                                                  start=start, end=ctx.now, max_pages=ctx.cfg.max_lookup_pages)
        sources += src
        if first_error(src):
            limits.append("%s 이벤트 조회 실패: %s" % (region, first_error(src).get("code")))
        if truncated:
            limits.append("%s 이벤트가 페이지 상한(%d)을 넘어 일부만 수집" % (region, ctx.cfg.max_lookup_pages))
        for ev in evs:
            if ev.get("user_identity_type") not in (None, "Root"):
                continue
            events.append(ev["event_id"])
            findings.append(finding("root:event:%s" % ev["event_id"], "<root_account>",
                                    "루트 이벤트 %s (%s, %s)" % (ev["event_name"], iso(parse_ts(ev["event_time"])), region),
                                    event_id=ev["event_id"], event_name=ev["event_name"], region=region,
                                    source_ip=ev.get("source_ip")))
    if cerr and not events and len(limits) == len(ctx.cfg.lookup_regions()):
        return err("루트 사용 확인 불가", sources, cerr)
    status = "FAIL" if findings else "PASS"
    return out(status, "최근 %d일 루트 사용 %s" % (lookback, "있음" if findings else "없음"), findings, sources, events,
               {"lookback_days": lookback}, limits, {"credential_report_generated": generated})


# ---------------------------------------------------------------------------
# IAM-03 루트 MFA
# ---------------------------------------------------------------------------
def check_root_mfa(ctx):
    summ = ctx.c.account_summary()
    rows, generated, csrc, cerr = _cred_or_error(ctx, "IAM-03")
    if summ["error"]:
        root = cr_root(rows)
        if cerr or not root:
            return err("루트 MFA 확인 불가", [summ] + csrc, summ["error"])
        enabled = root.get("mfa_active") == "true"
    else:
        enabled = (summ["response"] or {}).get("SummaryMap", {}).get("AccountMFAEnabled") == 1
    findings = [] if enabled else [finding("root:mfa", "<root_account>", "루트 계정 MFA 미설정")]
    return out("PASS" if enabled else "FAIL", "루트 MFA %s" % ("설정" if enabled else "미설정"), findings,
               [summ] + csrc[-1:])


# ---------------------------------------------------------------------------
# IAM-04 콘솔 사용자 MFA
# ---------------------------------------------------------------------------
def check_console_mfa(ctx):
    rows, generated, csrc, cerr = _cred_or_error(ctx, "IAM-04")
    if cerr:
        return err("자격 증명 보고서 없음", csrc, cerr)
    findings = []
    console = [r for r in cr_users(rows) if r.get("password_enabled") == "true"]
    for r in console:
        if r.get("mfa_active") != "true":
            findings.append(finding("user:%s" % r["user"], r.get("arn"), "콘솔 사용자 %s MFA 미설정" % r["user"],
                                    user=r["user"]))
    return out("FAIL" if findings else "PASS", "콘솔 사용자 %d명 중 MFA 미설정 %d명" % (len(console), len(findings)),
               findings, csrc[-1:], data={"console_users": len(console), "credential_report_generated": generated})


# ---------------------------------------------------------------------------
# IAM-05 장기 미사용 키 / IAM-06 교체 주기 / IAM-10 장기 자격 증명 사용
# ---------------------------------------------------------------------------
def check_unused_keys(ctx):
    rows, generated, csrc, cerr = _cred_or_error(ctx, "IAM-05")
    if cerr:
        return err("자격 증명 보고서 없음", csrc, cerr)
    limit = ctx.cfg.key_unused_days
    findings = []
    for r in cr_users(rows):
        for k in active_keys(r):
            ref = k["last_used"] if parse_ts(k["last_used"]) else k["last_rotated"]
            d = days_since(ctx.now, ref)
            if d is not None and d > limit:
                findings.append(finding("key:%s:%s" % (r["user"], k["slot"]), r.get("arn"),
                                        "%s 키%s %d일 미사용 (%s)" % (r["user"], k["slot"], d,
                                                                 "마지막 사용 " + k["last_used"] if parse_ts(k["last_used"]) else "사용 이력 없음, 발급 기준"),
                                        user=r["user"], slot=k["slot"], days=d))
    return out("FAIL" if findings else "PASS", "%d일 넘게 안 쓴 활성 키 %d개" % (limit, len(findings)), findings,
               csrc[-1:], thresholds={"key_unused_days": limit})


def check_key_rotation(ctx):
    rows, generated, csrc, cerr = _cred_or_error(ctx, "IAM-06")
    if cerr:
        return err("자격 증명 보고서 없음", csrc, cerr)
    limit = ctx.cfg.key_rotation_days
    findings = []
    for r in cr_users(rows):
        for k in active_keys(r):
            d = days_since(ctx.now, k["last_rotated"])
            if d is not None and d > limit:
                findings.append(finding("key:%s:%s" % (r["user"], k["slot"]), r.get("arn"),
                                        "%s 키%s 발급 후 %d일 미교체" % (r["user"], k["slot"], d),
                                        user=r["user"], slot=k["slot"], days=d, last_rotated=k["last_rotated"]))
    return out("FAIL" if findings else "PASS", "%d일 넘게 교체 안 한 활성 키 %d개" % (limit, len(findings)), findings,
               csrc[-1:], thresholds={"key_rotation_days": limit})


def check_long_term_key_use(ctx):
    rows, generated, csrc, cerr = _cred_or_error(ctx, "IAM-10")
    if cerr:
        return err("자격 증명 보고서 없음", csrc, cerr)
    lookback = ctx.cfg.lookback_days
    findings = []
    for r in cr_users(rows):
        for k in active_keys(r):
            d = days_since(ctx.now, k["last_used"])
            if d is not None and d <= lookback:
                findings.append(finding("key:%s:%s" % (r["user"], k["slot"]), r.get("arn"),
                                        "%s 키%s 로 최근 호출 (%d일 전, %s)" % (r["user"], k["slot"], d, k["last_used_service"]),
                                        user=r["user"], slot=k["slot"], days=d, service=k["last_used_service"]))
    return out("FAIL" if findings else "PASS", "최근 %d일 장기 액세스 키로 호출한 키 %d개" % (lookback, len(findings)),
               findings, csrc[-1:], thresholds={"lookback_days": lookback})


# ---------------------------------------------------------------------------
# IAM-07 사용자 직접 정책
# ---------------------------------------------------------------------------
def check_direct_user_policies(ctx):
    authz, src = ctx.authz()
    if first_error(src):
        return err("권한 정보 조회 불가", src, first_error(src))
    findings = []
    users = authz.get("UserDetailList", [])
    for u in users:
        managed = [p.get("PolicyName") for p in u.get("AttachedManagedPolicies", []) or []]
        inline = [p.get("PolicyName") for p in u.get("UserPolicyList", []) or []]
        if managed or inline:
            findings.append(finding("user:%s" % u["UserName"], u.get("Arn"),
                                    "%s 에 직접 연결된 정책 %d개" % (u["UserName"], len(managed) + len(inline)),
                                    managed=managed, inline=inline))
    return out("FAIL" if findings else "PASS", "사용자 %d명 중 직접 정책 연결 %d명" % (len(users), len(findings)),
               findings, src)


# ---------------------------------------------------------------------------
# IAM-08 비밀번호 정책
# ---------------------------------------------------------------------------
def password_policy_issues(pp, cfg):
    issues = []
    length = pp.get("MinimumPasswordLength", 0) or 0
    kinds = sum([bool(pp.get("RequireUppercaseCharacters") or pp.get("RequireLowercaseCharacters")),
                 bool(pp.get("RequireNumbers")), bool(pp.get("RequireSymbols"))])
    if not ((kinds >= 2 and length >= 10) or (kinds >= 3 and length >= 8)):
        issues.append("복잡도 미달 (최소 %d자, %d종)" % (length, kinds))
    max_age = pp.get("MaxPasswordAge")
    if not max_age or max_age > cfg.password_max_age_days:
        issues.append("최대 사용기간 %s (기준 %d일 이하)" % (max_age or "무제한", cfg.password_max_age_days))
    reuse = pp.get("PasswordReusePrevention") or 0
    if reuse < cfg.password_reuse_min:
        issues.append("재사용 제한 %d개 (기준 %d개 이상)" % (reuse, cfg.password_reuse_min))
    return issues, {"min_length": length, "char_kinds": kinds, "max_age": max_age, "reuse_prevention": reuse}


def check_password_policy(ctx):
    src = ctx.c.password_policy()
    rows, generated, csrc, cerr = _cred_or_error(ctx, "IAM-08")
    thresholds = {"complexity": "2종 10자 이상 또는 3종 8자 이상", "password_max_age_days": ctx.cfg.password_max_age_days,
                  "password_reuse_min": ctx.cfg.password_reuse_min}
    findings = []
    if src["error"]:
        if src["error"].get("code") != "NoSuchEntity":
            return err("비밀번호 정책 조회 불가", [src], src["error"])
        findings.append(finding("account:password-policy", "account", "계정 비밀번호 정책이 설정되지 않음"))
        policy_view = None
    else:
        issues, policy_view = password_policy_issues((src["response"] or {}).get("PasswordPolicy", {}), ctx.cfg)
        for i in issues:
            findings.append(finding("account:password-policy:%s" % i.split(" ")[0], "account", i))
    if not cerr:
        for r in cr_users(rows):
            if r.get("password_enabled") != "true":
                continue
            ref = r.get("password_last_changed") if parse_ts(r.get("password_last_changed")) else r.get("user_creation_time")
            d = days_since(ctx.now, ref)
            if d is not None and d > ctx.cfg.password_max_age_days:
                findings.append(finding("user:%s:password-age" % r["user"], r.get("arn"),
                                        "%s 비밀번호 %d일 미변경" % (r["user"], d), user=r["user"], days=d))
    return out("FAIL" if findings else "PASS", "비밀번호 정책·사용자 비밀번호 미흡 %d건" % len(findings), findings,
               [src] + csrc[-1:], thresholds=thresholds, data={"policy": policy_view})


# ---------------------------------------------------------------------------
# IAM-09 장기 미사용 사용자·역할
# ---------------------------------------------------------------------------
def check_inactive_principals(ctx):
    rows, generated, csrc, cerr = _cred_or_error(ctx, "IAM-09")
    authz, asrc = ctx.authz()
    limit = ctx.cfg.principal_inactive_days
    findings, sources = [], []
    if not cerr:
        sources += csrc[-1:]
        for r in cr_users(rows):
            times = [parse_ts(r.get(c)) for c in ("password_last_used", "access_key_1_last_used_date",
                                                   "access_key_2_last_used_date")]
            times = [t for t in times if t]
            last = max(times) if times else parse_ts(r.get("user_creation_time"))
            if last and (ctx.now - last).days > limit:
                findings.append(finding("user:%s" % r["user"], r.get("arn"),
                                        "사용자 %s %d일 미사용 (%s)" % (r["user"], (ctx.now - last).days,
                                                                  "마지막 활동" if times else "사용 이력 없음, 생성일 기준"),
                                        days=(ctx.now - last).days, last_activity=iso(last)))
    if not first_error(asrc):
        sources += asrc
        for r in authz.get("RoleDetailList", []):
            if (r.get("Path") or "").startswith("/aws-service-role/"):
                continue
            last = parse_ts((r.get("RoleLastUsed") or {}).get("LastUsedDate"))
            ref = last or parse_ts(r.get("CreateDate"))
            if ref and (ctx.now - ref).days > limit:
                findings.append(finding("role:%s" % r["RoleName"], r.get("Arn"),
                                        "역할 %s %d일 미사용 (%s)" % (r["RoleName"], (ctx.now - ref).days,
                                                                  "마지막 사용" if last else "사용 이력 없음, 생성일 기준"),
                                        days=(ctx.now - ref).days, last_used=iso(last)))
    if cerr and first_error(asrc):
        return err("미사용 주체 확인 불가", csrc + asrc, cerr)
    return out("FAIL" if findings else "PASS", "%d일 넘게 안 쓴 사용자·역할 %d개" % (limit, len(findings)), findings,
               sources, thresholds={"principal_inactive_days": limit},
               limits=["역할 RoleLastUsed 는 최근 400일까지만 추적된다"])


# ---------------------------------------------------------------------------
# IAM-11 태그
# ---------------------------------------------------------------------------
def check_owner_tags(ctx):
    authz, src = ctx.authz()
    if first_error(src):
        return err("권한 정보 조회 불가", src, first_error(src))
    required = ctx.cfg.required_tag_keys
    findings = []
    items = [("user", u.get("UserName"), u.get("Arn"), u.get("Tags") or []) for u in authz.get("UserDetailList", [])]
    items += [("role", r.get("RoleName"), r.get("Arn"), r.get("Tags") or []) for r in authz.get("RoleDetailList", [])
              if not (r.get("Path") or "").startswith("/aws-service-role/")]
    for kind, name, arn, tags in items:
        keys = {t.get("Key") for t in tags}
        missing = [k for k in required if k not in keys] if required else ([] if keys else ["(태그 없음)"])
        if missing:
            findings.append(finding("%s:%s" % (kind, name), arn, "%s %s 필수 태그 누락: %s" % (kind, name, ", ".join(missing)),
                                    missing=missing))
    return out("FAIL" if findings else "PASS", "주체 %d개 중 태그 누락 %d개" % (len(items), len(findings)), findings, src,
               thresholds={"required_tag_keys": required or "태그 1개 이상"})


# ---------------------------------------------------------------------------
# 정책 분석 기반 점검 (IAM-12, 14, 15, 19, 21)
# ---------------------------------------------------------------------------
MFA_KEYS = ["aws:MultiFactorAuthPresent", "aws:MultiFactorAuthAge"]
SOURCE_KEYS = ["aws:SourceIp", "aws:SourceVpc", "aws:SourceVpce"]


def privileged_grants(stmts):
    reasons = []
    if pol.grants(stmts, "zzzunlisted:ZzzAction", all_resources=True):
        reasons.append("Action '*' (Resource '*')")
    elif pol.grants(stmts, "iam:ZzzUnlistedAction"):
        reasons.append("iam:*")
    passrole = pol.grants(stmts, "iam:PassRole", all_resources=True)
    if passrole:
        reasons.append("iam:PassRole on '*'")
    unconditional = bool(pol.unconditional(pol.grants(stmts, "zzzunlisted:ZzzAction", all_resources=True))
                         or pol.unconditional(pol.grants(stmts, "iam:ZzzUnlistedAction"))
                         or pol.unconditional(passrole))
    return reasons, unconditional


def _authz_guard(ctx):
    authz, src = ctx.authz()
    e = first_error(src)
    return src, e


def check_privileged(ctx):
    src, e = _authz_guard(ctx)
    if e:
        return err("권한 정보 조회 불가", src, e)
    findings, inventory = [], []
    for kind, name, arn, detail, stmts in ctx.index().principals():
        reasons, unconditional = privileged_grants(stmts)
        if not reasons:
            continue
        inventory.append({"kind": kind, "name": name, "arn": arn, "reasons": reasons, "unconditional": unconditional})
        if kind == "user" and unconditional:
            findings.append(finding("user:%s" % name, arn, "사용자 %s 조건 없는 특수 권한: %s" % (name, ", ".join(reasons)),
                                    reasons=reasons))
    return out("FAIL" if findings else "PASS",
               "특수권한 주체 %d개 (조건 없는 특수권한 사용자 %d명)" % (len(inventory), len(findings)), findings, src,
               limits=["신원 기반 정책의 Allow 만 평가 (Deny·권한 경계·SCP 미반영)"],
               data={"privileged_inventory": inventory})


def check_mfa_conditions(ctx):
    rows, generated, csrc, cerr = _cred_or_error(ctx, "IAM-14")
    src, e = _authz_guard(ctx)
    if cerr or e:
        return err("MFA 조건 확인 불가", csrc + src, cerr or e)
    console = {r["user"] for r in cr_users(rows) if r.get("password_enabled") == "true"}
    findings = []
    for kind, name, arn, detail, stmts in ctx.index().principals():
        if kind != "user" or name not in console:
            continue
        hits = pol.any_condition(stmts, MFA_KEYS)
        if not hits:
            findings.append(finding("user:%s" % name, arn, "콘솔 사용자 %s 에 MFA 조건 정책 없음" % name))
    return out("FAIL" if findings else "PASS", "콘솔 사용자 %d명 중 MFA 강제 조건 없음 %d명" % (len(console), len(findings)),
               findings, csrc[-1:] + src, thresholds={"condition_keys": MFA_KEYS})


def check_source_conditions(ctx):
    src, e = _authz_guard(ctx)
    if e:
        return err("권한 정보 조회 불가", src, e)
    findings, admins = [], 0
    for kind, name, arn, detail, stmts in ctx.index().principals():
        if kind != "user":
            continue
        reasons, _ = privileged_grants(stmts)
        if not reasons:
            continue
        admins += 1
        if not pol.any_condition(stmts, SOURCE_KEYS):
            findings.append(finding("user:%s" % name, arn, "특수권한 사용자 %s 에 접속 위치 제한 조건 없음" % name))
    return out("FAIL" if findings else "PASS", "특수권한 사용자 %d명 중 위치 제한 없음 %d명" % (admins, len(findings)),
               findings, src, thresholds={"condition_keys": SOURCE_KEYS})


def _holds_any(stmts, actions):
    return sorted({a for a in actions if pol.unconditional(pol.grants(stmts, a))})


def check_separation_of_duties(ctx):
    src, e = _authz_guard(ctx)
    if e:
        return err("권한 정보 조회 불가", src, e)
    findings = []
    for kind, name, arn, detail, stmts in ctx.index().principals():
        iam_admin = _holds_any(stmts, registry.IAM_ADMIN_ACTIONS)
        tamper = _holds_any(stmts, registry.LOG_TAMPER_ACTIONS)
        if iam_admin and tamper:
            findings.append(finding("%s:%s" % (kind, name), arn,
                                    "%s %s 가 IAM 권한 관리와 로그 중지·삭제 권한을 함께 가짐" % (kind, name),
                                    iam_admin=iam_admin, log_tamper=tamper))
    return out("FAIL" if findings else "PASS", "직무 분리 위반 조합 %d개" % len(findings), findings, src,
               thresholds={"iam_admin_actions": registry.IAM_ADMIN_ACTIONS,
                           "log_tamper_actions": registry.LOG_TAMPER_ACTIONS})


def check_kms_admins(ctx):
    src, e = _authz_guard(ctx)
    if e:
        return err("권한 정보 조회 불가", src, e)
    holders = []
    for kind, name, arn, detail, stmts in ctx.index().principals():
        held = sorted({a for a in registry.KMS_ADMIN_ACTIONS if pol.grants(stmts, a)})
        if held:
            holders.append(finding("%s:%s" % (kind, name), arn, "%s %s KMS 키 관리 권한 %d개" % (kind, name, len(held)),
                                   actions=held))
    return out("INFO", "KMS 키 관리 권한 보유 주체 %d개" % len(holders), holders, src,
               limits=["KMS 키 정책·그랜트로 받은 권한은 보지 않음"])


# ---------------------------------------------------------------------------
# IAM-13 CloudTrail
# ---------------------------------------------------------------------------
def _management_read_write_all(selectors):
    resp = selectors or {}
    for s in resp.get("EventSelectors", []) or []:
        if s.get("IncludeManagementEvents", True) and s.get("ReadWriteType") == "All":
            return True
    for s in resp.get("AdvancedEventSelectors", []) or []:
        fields = {f.get("Field"): f for f in s.get("FieldSelectors", [])}
        cat = fields.get("eventCategory", {})
        if "Management" in (cat.get("Equals") or []) and "readOnly" not in fields:
            return True
    return False


def check_cloudtrail(ctx):
    d = ctx.c.call("cloudtrail", "describe_trails", region=ctx.cfg.home_region, includeShadowTrails=True)
    if d["error"]:
        return err("트레일 조회 불가", [d], d["error"])
    sources = [d]
    trails = (d["response"] or {}).get("trailList", [])
    seen, good, summaries = set(), [], []
    for t in trails:
        arn = t.get("TrailARN")
        if arn in seen:
            continue
        seen.add(arn)
        home = t.get("HomeRegion") or ctx.cfg.home_region
        st = ctx.c.call("cloudtrail", "get_trail_status", region=home, Name=arn)
        sel = ctx.c.call("cloudtrail", "get_event_selectors", region=home, TrailName=arn)
        sources += [st, sel]
        view = {
            "trail_arn": arn,
            "home_region": home,
            "is_logging": (st["response"] or {}).get("IsLogging"),
            "multi_region": t.get("IsMultiRegionTrail"),
            "global_service_events": t.get("IncludeGlobalServiceEvents"),
            "log_file_validation": t.get("LogFileValidationEnabled"),
            "s3_bucket": t.get("S3BucketName"),
            "organization_trail": t.get("IsOrganizationTrail"),
            "management_read_write_all": None if sel["error"] else _management_read_write_all(sel["response"]),
            "latest_delivery_error": (st["response"] or {}).get("LatestDeliveryError"),
        }
        summaries.append(view)
        if all([view["is_logging"], view["multi_region"], view["global_service_events"],
                view["log_file_validation"], view["management_read_write_all"]]):
            good.append(arn)
    findings = []
    if not good:
        if not summaries:
            findings.append(finding("trail:none", "cloudtrail", "트레일 없음 (이벤트 기록은 90일만 남음)"))
        for v in summaries:
            missing = [k for k in ("is_logging", "multi_region", "global_service_events", "log_file_validation",
                                   "management_read_write_all") if not v[k]]
            findings.append(finding("trail:%s" % v["trail_arn"], v["trail_arn"],
                                    "트레일 조건 미충족: %s" % ", ".join(missing), missing=missing))
    return out("FAIL" if findings else "PASS",
               "요건을 모두 갖춘 트레일 %d개 / 전체 %d개" % (len(good), len(summaries)), findings, sources,
               thresholds={"required": ["IsLogging", "IsMultiRegionTrail", "IncludeGlobalServiceEvents",
                                        "LogFileValidationEnabled", "관리 이벤트 ReadWriteType=All"]},
               limits=["보존기간은 트레일 S3 버킷 수명주기 설정 쪽이라 판정하지 않음"],
               data={"trails": summaries})


# ---------------------------------------------------------------------------
# IAM-16 권한 변경 이력
# ---------------------------------------------------------------------------
def check_iam_change_events(ctx):
    start, end = ctx.event_window()
    region = ctx.cfg.iam_event_region
    events, sources, limits, rows = [], [], [], []
    for name in registry.IAM_CHANGE_EVENTS:
        evs, src, truncated = ctx.c.lookup_events(region, event_name=name, start=start, end=end,
                                                  max_pages=ctx.cfg.max_lookup_pages)
        sources += src
        if first_error(src):
            limits.append("%s 조회 실패: %s" % (name, first_error(src).get("code")))
        if truncated:
            limits.append("%s 이벤트가 페이지 상한을 넘어 일부만 수집" % name)
        for ev in evs:
            events.append(ev["event_id"])
            rows.append({"event_id": ev["event_id"], "event_name": ev["event_name"],
                         "event_time": iso(parse_ts(ev["event_time"])), "actor": ev.get("user_arn") or ev.get("username"),
                         "error_code": ev.get("error_code"),
                         "target": [r.get("ResourceName") for r in ev.get("resources") or []]})
    if len([l for l in limits if "조회 실패" in l]) == len(registry.IAM_CHANGE_EVENTS):
        return err("권한 변경 이벤트 조회 불가", sources, first_error(sources))
    rows.sort(key=lambda r: r["event_time"] or "")
    return out("INFO", "%s ~ %s IAM 변경 이벤트 %d건" % (iso(start), iso(end), len(rows)), [], sources, events,
               thresholds={"window_start": iso(start), "window_end": iso(end), "region": region},
               limits=limits, data={"changes": rows})


# ---------------------------------------------------------------------------
# IAM-17 서비스별 마지막 접근
# ---------------------------------------------------------------------------
def check_unused_services(ctx):
    src, e = _authz_guard(ctx)
    if e:
        return err("권한 정보 조회 불가", src, e)
    limit = ctx.cfg.unused_service_days
    principals = ctx.index().principals()
    limits = []
    if len(principals) > ctx.cfg.max_last_accessed_principals:
        limits.append("주체 %d개 중 앞 %d개만 조회" % (len(principals), ctx.cfg.max_last_accessed_principals))
    sources, findings = list(src), []
    for kind, name, arn, detail, stmts in principals[:ctx.cfg.max_last_accessed_principals]:
        created = parse_ts(detail.get("CreateDate"))
        if created and (ctx.now - created).days <= limit:
            continue
        job = ctx.c.call("iam", "generate_service_last_accessed_details", Arn=arn)
        sources.append(job)
        job_id = (job["response"] or {}).get("JobId")
        if not job_id:
            limits.append("%s 작업 생성 실패" % name)
            continue
        res = None
        deadline = ctx.cfg.last_accessed_poll_seconds
        waited = 0
        while True:
            res = ctx.c.call("iam", "get_service_last_accessed_details", cache=False, JobId=job_id)
            status = (res["response"] or {}).get("JobStatus")
            if res["error"] or status in ("COMPLETED", "FAILED") or waited >= deadline:
                break
            ctx.sleep(1)
            waited += 1
        sources.append(res)
        if (res["response"] or {}).get("JobStatus") != "COMPLETED":
            limits.append("%s 마지막 접근 정보 미완료" % name)
            continue
        unused = []
        for svc in (res["response"] or {}).get("ServicesLastAccessed", []):
            last = parse_ts(svc.get("LastAuthenticated"))
            if last is None or (ctx.now - last).days > limit:
                unused.append(svc.get("ServiceNamespace"))
        if unused:
            findings.append(finding("%s:%s" % (kind, name), arn, "%s %s 미사용 서비스 권한 %d개" % (kind, name, len(unused)),
                                    services=sorted(unused)))
    return out("FAIL" if findings else "PASS", "미사용 서비스 권한을 가진 주체 %d개" % len(findings), findings, sources,
               thresholds={"unused_service_days": limit}, limits=limits + ["마지막 접근 정보는 최근 400일까지만 추적"])


# ---------------------------------------------------------------------------
# IAM-18 외부 계정 신뢰
# ---------------------------------------------------------------------------
def _trusted_accounts(trust_doc):
    found = []
    for s in pol.statements(trust_doc):
        if s.get("Effect") != "Allow":
            continue
        principal = s.get("Principal")
        values = []
        if principal == "*":
            values = ["*"]
        elif isinstance(principal, dict):
            aws = principal.get("AWS")
            values = aws if isinstance(aws, list) else ([aws] if aws else [])
        for v in values:
            if v == "*":
                found.append(("*", bool(s.get("Condition"))))
            elif str(v).isdigit():
                found.append((str(v), bool(s.get("Condition"))))
            elif str(v).startswith("arn:"):
                parts = str(v).split(":")
                if len(parts) > 4:
                    found.append((parts[4], bool(s.get("Condition"))))
    return found


def check_external_trust(ctx):
    src, e = _authz_guard(ctx)
    if e:
        return err("권한 정보 조회 불가", src, e)
    account, idsrc = ctx.account_id()
    allowed = set(ctx.cfg.allowed_external_accounts)
    sources, findings, limits = list(src) + [idsrc], [], []
    for r in ctx.authz()[0].get("RoleDetailList", []):
        for acct, conditional in _trusted_accounts(r.get("AssumeRolePolicyDocument")):
            if acct == account or acct in allowed:
                continue
            findings.append(finding("role:%s:trust:%s" % (r["RoleName"], acct), r.get("Arn"),
                                    "역할 %s 가 %s 를 신뢰%s" % (r["RoleName"], "모든 주체(*)" if acct == "*" else "외부 계정 " + acct,
                                                          " (조건 있음)" if conditional else ""),
                                    account=acct, conditional=conditional))
    for region in ctx.cfg.access_analyzer_regions:
        analyzers, asrc = ctx.c.paginate("accessanalyzer", "list_analyzers", "analyzers", "nextToken", "nextToken",
                                         region=region)
        sources += asrc
        if first_error(asrc):
            limits.append("%s 분석기 조회 실패: %s" % (region, first_error(asrc).get("code")))
            continue
        external = [a for a in analyzers if a.get("type") in ("ACCOUNT", "ORGANIZATION") and a.get("status") == "ACTIVE"]
        if not external:
            findings.append(finding("analyzer:%s" % region, region, "%s 에 외부 접근 분석기 없음" % region))
            continue
        for a in external:
            items, fsrc = ctx.c.paginate("accessanalyzer", "list_findings", "findings", "nextToken", "nextToken",
                                         region=region, analyzerArn=a["arn"],
                                         filter={"status": {"eq": ["ACTIVE"]}})
            sources += fsrc
            for f in items:
                findings.append(finding("analyzer-finding:%s" % f.get("id"), f.get("resource"),
                                        "외부 접근 결과: %s %s" % (f.get("resourceType"), f.get("resource")),
                                        finding_id=f.get("id"), principal=f.get("principal"), region=region))
    analyzer_failed = any("분석기 조회 실패" in l for l in limits)
    status = "FAIL" if findings else ("ERROR" if analyzer_failed else "PASS")
    return out(status, "외부 신뢰·외부 접근 %d건%s" % (len(findings), ", 분석기 조회 실패" if analyzer_failed else ""),
               findings, sources,
               thresholds={"allowed_external_accounts": sorted(allowed)}, limits=limits)


# ---------------------------------------------------------------------------
# IAM-20 주의 이벤트
# ---------------------------------------------------------------------------
def check_notable_events(ctx):
    start, end = ctx.event_window()
    findings, events, sources, limits, info = [], [], [], [], []
    for name, scope, risky in registry.NOTABLE_EVENTS:
        regions = [ctx.cfg.iam_event_region] if scope == "iam" else ctx.cfg.lookup_regions()
        for region in regions:
            evs, src, truncated = ctx.c.lookup_events(region, event_name=name, start=start, end=end,
                                                      max_pages=ctx.cfg.max_lookup_pages)
            sources += src
            if first_error(src):
                limits.append("%s/%s 조회 실패" % (region, name))
            if truncated:
                limits.append("%s/%s 일부만 수집" % (region, name))
            for ev in evs:
                is_risky = risky
                if name == "ConsoleLogin":
                    result = (ev.get("response_elements") or {}).get("ConsoleLogin")
                    is_risky = ev.get("user_identity_type") == "Root" or result == "Failure"
                row = {"event_id": ev["event_id"], "event_name": name, "region": region,
                       "event_time": iso(parse_ts(ev["event_time"])), "actor": ev.get("user_arn") or ev.get("username"),
                       "source_ip": ev.get("source_ip"), "identity_type": ev.get("user_identity_type")}
                events.append(ev["event_id"])
                if is_risky:
                    findings.append(finding("event:%s" % ev["event_id"], row["actor"],
                                            "%s %s (%s)" % (name, row["actor"], row["event_time"]), **row))
                else:
                    info.append(row)
    failed = [l for l in limits if "조회 실패" in l]
    total = sum(1 if scope == "iam" else len(ctx.cfg.lookup_regions()) for _, scope, _ in registry.NOTABLE_EVENTS)
    if failed and len(failed) == total:
        return err("주의 이벤트 조회 불가", sources, first_error(sources))
    status = "FAIL" if findings else ("ERROR" if failed else "PASS")
    return out(status, "주의 이벤트 %d건, 참고 이벤트 %d건%s" % (len(findings), len(info),
                                                       ", 일부 조회 실패 %d건" % len(failed) if failed else ""),
               findings, sources, events, thresholds={"window_start": iso(start), "window_end": iso(end)},
               limits=limits, data={"reference_events": info})


# IAM-22 는 실행기가 비교 결과를 넣는다.
def check_run_record(ctx):
    return out("INFO", "점검 실행 기록", [], [])


RUNNERS = {
    "IAM-01": check_root_access_key,
    "IAM-02": check_root_usage,
    "IAM-03": check_root_mfa,
    "IAM-04": check_console_mfa,
    "IAM-05": check_unused_keys,
    "IAM-06": check_key_rotation,
    "IAM-07": check_direct_user_policies,
    "IAM-08": check_password_policy,
    "IAM-09": check_inactive_principals,
    "IAM-10": check_long_term_key_use,
    "IAM-11": check_owner_tags,
    "IAM-12": check_privileged,
    "IAM-13": check_cloudtrail,
    "IAM-14": check_mfa_conditions,
    "IAM-15": check_source_conditions,
    "IAM-16": check_iam_change_events,
    "IAM-17": check_unused_services,
    "IAM-18": check_external_trust,
    "IAM-19": check_separation_of_duties,
    "IAM-20": check_notable_events,
    "IAM-21": check_kms_admins,
    "IAM-22": check_run_record,
}
