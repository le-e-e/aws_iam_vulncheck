"""알림 (Discord, 메일). 기록이 아니라 알림이다. 내용은 모두 증적 JSON 에서 읽는다."""
import json
import urllib.request

from . import registry


def _post_json(url, payload, timeout=10):
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                 headers={"Content-Type": "application/json", "User-Agent": "DiscordBot (https://github.com/le-e-e/aws_iam_vulncheck, 2.0)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status


def discord_payload(doc, max_fields=20):
    summ = doc.get("summary", {})
    fails = [c for c in doc.get("checks", []) if c["status"] == "FAIL"]
    fails.sort(key=lambda c: (not c["immediate_alert"], registry.GRADE_ORDER.get(c["grade"], 9), c["check_id"]))
    errors = [c for c in doc.get("checks", []) if c["status"] == "ERROR"]
    immediate = summ.get("immediate_alerts", [])
    risk = summ.get("by_grade_fail", {}).get("위험", 0)
    color = 0xFF0000 if immediate or risk > 3 else (0xFFFF00 if fails else 0x00FF00)
    title = ("[즉시 확인] " if immediate else "") + "ISMS-P 기준 IAM 점검 결과"
    desc = "계정 %s · %s\n위험 %d · 권고 %d · 점검 불가 %d" % (
        doc["account"]["account_id"], doc["run"]["started_at"], risk,
        summ.get("by_grade_fail", {}).get("권고", 0), len(errors))
    rs = doc.get("review_status") or {}
    if rs.get("overdue"):
        desc += "\n주간 검토 기한이 지났습니다 (마지막 검토 %s)" % (rs.get("last_reviewed_at") or "없음")
    transitions = (doc.get("remediation") or {}).get("transitions", [])
    if transitions:
        unexplained = len([t for t in transitions if t["verification"] == "unexplained"])
        desc += "\n실패→통과 %d건 (근거 없음 %d건)" % (len(transitions), unexplained)
    fields = []
    for c in fails[:max_fields]:
        value = c["summary"]
        if c["findings"]:
            value += "\n" + "\n".join("- " + f["message"] for f in c["findings"][:3])
            if len(c["findings"]) > 3:
                value += "\n외 %d건" % (len(c["findings"]) - 3)
        fields.append({"name": "%s %s [%s] (%s)" % (c["check_id"], c["title"], c["grade"], ", ".join(c["controls"]))[:256],
                       "value": value[:1024], "inline": False})
    for c in errors[:max(0, max_fields - len(fields))]:
        fields.append({"name": "%s %s [점검 불가]" % (c["check_id"], c["title"]), "value": c["summary"][:1024],
                       "inline": False})
    return {"embeds": [{
        "title": title, "description": desc, "color": color, "fields": fields,
        "footer": {"text": "원본 SHA-256 %s" % (doc.get("integrity") or {}).get("content_sha256", "")[:16]},
        "timestamp": doc["run"]["started_at"],
    }]}


def review_bundle_payload(bundle):
    runs = bundle["runs"]
    bad = [r for r in runs if not r.get("hash_verified")]
    lines = ["검토 기간 %s ~ %s" % (bundle["period"]["start"], bundle["period"]["end"]),
             "실행 문서 %d개 (해시 불일치 %d개)" % (len(runs), len(bad)),
             "근거 없는 실패→통과 %d건" % len(bundle["unexplained_transitions"])]
    for item in bundle["unexplained_transitions"][:10]:
        lines.append("- %s %s" % (item["check_id"], item["finding_key"]))
    if len(bundle["unexplained_transitions"]) > 10:
        lines.append("외 %d건" % (len(bundle["unexplained_transitions"]) - 10))
    return {"embeds": [{"title": "주간 IAM 점검 검토 요청", "description": "\n".join(lines), "color": 0x2B6CB0}]}


def send_discord(url, payload):
    if not url:
        return None
    try:
        return _post_json(url, payload)
    except Exception as e:
        print("Discord 알림 실패: %s" % e)
        return None


def send_email(ses_client, sender, recipient, subject, html_body):
    if not (sender and recipient):
        return None
    return ses_client.send_email(
        Source=sender, Destination={"ToAddresses": [recipient]},
        Message={"Subject": {"Data": subject, "Charset": "UTF-8"},
                 "Body": {"Html": {"Data": html_body, "Charset": "UTF-8"}}})
