"""증적 JSON → 사람용 보고서(HTML, 선택적으로 PDF).

보고서는 JSON 에서만 만든다. AWS 를 다시 부르지 않으므로 보고서의 모든 숫자는
JSON 원본(해시로 고정됨)에서 나온다. 보고서 첫머리에 그 JSON 의 해시와 검증 결과를 적는다.

사용:
    python -m iamcheck.report run.json -o report.html
    python -m iamcheck.report run.json -o report.pdf --pdf   # weasyprint 가 설치돼 있을 때
"""
import argparse
import html
import json
import sys

from . import registry
from .evidence import verify_document

STATUS_COLOR = {"PASS": "#2f855a", "FAIL": "#c53030", "INFO": "#2b6cb0", "ERROR": "#b7791f"}
VERDICT_COLOR = {"자동 점검 기준 미흡": "#c53030", "권고 사항 있음": "#dd6b20", "일부 점검 불가": "#b7791f",
                 "증적 수집 (판정 없음)": "#2b6cb0", "자동 점검 항목 충족": "#2f855a"}

CSS = """
body{font-family:'Malgun Gothic','Apple SD Gothic Neo',Arial,sans-serif;color:#1a202c;margin:32px;font-size:13px;line-height:1.5}
h1{font-size:22px;margin:0 0 4px} h2{font-size:17px;border-bottom:2px solid #e2e8f0;padding-bottom:6px;margin-top:32px}
h3{font-size:14px;margin:20px 0 6px} table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{border:1px solid #e2e8f0;padding:6px 8px;text-align:left;vertical-align:top} th{background:#edf2f7}
.meta td{border:none;padding:2px 8px 2px 0} .badge{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:12px}
.mono{font-family:Consolas,Menlo,monospace;font-size:11px;word-break:break-all} .muted{color:#718096}
.ok{color:#2f855a;font-weight:bold} .bad{color:#c53030;font-weight:bold} .card{display:inline-block;margin-right:16px}
.card b{font-size:26px;display:block}
"""


def e(v):
    return html.escape("" if v is None else str(v))


def badge(text, color):
    return '<span class="badge" style="background:%s">%s</span>' % (color, e(text))


def render_html(doc, max_findings=20):
    v = verify_document(doc)
    checks = {c["check_id"]: c for c in doc.get("checks", [])}
    sources = {s["source_id"]: s for s in doc.get("sources", [])}
    run, acct, summ = doc.get("run", {}), doc.get("account", {}), doc.get("summary", {})
    p = []
    p.append("<!DOCTYPE html><html lang='ko'><head><meta charset='utf-8'><title>ISMS-P IAM 점검 보고서</title>"
             "<style>%s</style></head><body>" % CSS)
    p.append("<h1>ISMS-P 기준 AWS IAM 점검 보고서</h1>")
    p.append("<p class='muted'>이 보고서는 아래 해시의 증적 JSON 원본에서 생성했습니다. 판정·수치의 근거는 모두 그 원본에 있습니다.</p>")
    p.append("<table class='meta'>")
    rows = [
        ("계정", acct.get("account_id")), ("수집 주체", acct.get("collector_arn")),
        ("수집 시각(UTC)", run.get("started_at")), ("실행 ID", run.get("run_id")),
        ("Lambda 요청 ID", run.get("lambda_request_id")),
        ("리전", ", ".join((doc.get("regions") or {}).get("cloudtrail_lookup", []))),
        ("도구·레지스트리", "%s / %s" % ((doc.get("tool") or {}).get("version"), (doc.get("tool") or {}).get("registry_version"))),
        ("원본 저장 위치", ((doc.get("storage") or {}).get("bucket") or "로컬") + " / " + str((doc.get("storage") or {}).get("key"))),
    ]
    for k, val in rows:
        p.append("<tr><td class='muted'>%s</td><td>%s</td></tr>" % (e(k), e(val)))
    p.append("<tr><td class='muted'>원본 SHA-256</td><td class='mono'>%s</td></tr>" % e(v["claimed"]))
    p.append("<tr><td class='muted'>해시 검증</td><td class='%s'>%s</td></tr>" % (
        "ok" if v["match"] else "bad", "일치" if v["match"] else "불일치 (원본 변경 의심, 이 보고서를 증적으로 쓰지 마세요)"))
    p.append("</table>")

    # ---- 요약 ----
    p.append("<h2>1. 요약</h2>")
    by = summ.get("by_status", {})
    for st in ("FAIL", "PASS", "INFO", "ERROR"):
        p.append("<div class='card'><b style='color:%s'>%d</b>%s</div>" % (
            STATUS_COLOR[st], by.get(st, 0), {"FAIL": "미흡", "PASS": "양호", "INFO": "증적 수집", "ERROR": "점검 불가"}[st]))
    fails = summ.get("by_grade_fail", {})
    p.append("<p>미흡 점검 중 위험 %d개, 권고 %d개." % (fails.get("위험", 0), fails.get("권고", 0)))
    if summ.get("immediate_alerts"):
        p.append(" <span class='bad'>즉시 확인 필요: %s</span>" % e(", ".join(summ["immediate_alerts"])))
    p.append("</p>")
    rs = doc.get("review_status") or {}
    if rs:
        p.append("<p>사람 검토 주기 %s일, 마지막 검토 %s%s.</p>" % (
            e(rs.get("cadence_days")), e(rs.get("last_reviewed_at") or "기록 없음"),
            " <span class='bad'>(검토 기한 지남)</span>" if rs.get("overdue") else ""))

    p.append("<h2>2. 통제별 결과</h2><table><tr><th>통제</th><th>항목</th><th>충족 수준</th><th>자동 점검 판정</th><th>점검</th></tr>")
    for c in doc.get("controls", []):
        chk = " ".join("%s(%s)" % (x["check_id"], {"PASS": "양호", "FAIL": "미흡", "INFO": "수집", "ERROR": "불가"}[x["status"]])
                       for x in c["checks"])
        p.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            e(c["control_id"]), e(c["name"]), e(c["coverage"]),
            badge(c["verdict"], VERDICT_COLOR.get(c["verdict"], "#4a5568")), e(chk)))
    p.append("</table><p class='muted'>충족 수준이 '부분 충족'·'증적 보조'인 통제는 자동 점검 판정만으로 통제 충족을 주장할 수 없습니다. "
             "각 통제의 '자동 점검 범위 밖' 항목은 부록에 있습니다. 나머지 ISMS-P 통제는 이 도구의 자동 점검 범위 밖입니다.</p>")

    # ---- 미흡 상세 ----
    p.append("<h2>3. 미흡 점검 상세</h2>")
    failing = [c for c in doc.get("checks", []) if c["status"] in ("FAIL", "ERROR")]
    failing.sort(key=lambda c: (registry.GRADE_ORDER.get(c["grade"], 9), c["check_id"]))
    if not failing:
        p.append("<p>미흡하거나 점검 불가인 항목이 없습니다.</p>")
    for c in failing:
        p.append("<h3>%s %s %s %s</h3>" % (e(c["check_id"]), e(c["title"]), badge(c["status_label"], STATUS_COLOR[c["status"]]),
                                          badge(c["grade"], "#4a5568")))
        p.append("<p>%s<br><span class='muted'>통제 %s · 판정 규칙: %s</span></p>" % (
            e(c["summary"]), e(", ".join(c["controls"])), e(c["rule"])))
        if c["findings"]:
            p.append("<table><tr><th>대상</th><th>내용</th></tr>")
            for f in c["findings"][:max_findings]:
                p.append("<tr><td class='mono'>%s</td><td>%s</td></tr>" % (e(f.get("resource")), e(f.get("message"))))
            if len(c["findings"]) > max_findings:
                p.append("<tr><td colspan='2' class='muted'>외 %d건 (원본 JSON 참고)</td></tr>" % (len(c["findings"]) - max_findings))
            p.append("</table>")
        for lim in c.get("limits", []):
            p.append("<p class='muted'>한계: %s</p>" % e(lim))

    # ---- 재검증 ----
    rem = doc.get("remediation") or {}
    p.append("<h2>4. 조치 확인 (직전 실행 대비 실패→통과)</h2>")
    prev = rem.get("previous_run")
    if not prev:
        p.append("<p>비교할 직전 실행이 없습니다.</p>")
    else:
        p.append("<p class='muted'>직전 실행 %s, SHA-256 <span class='mono'>%s</span></p>" % (e(prev.get("key")), e(prev.get("content_sha256"))))
        if not rem.get("transitions"):
            p.append("<p>사라진 발견 사항이 없습니다.</p>")
        else:
            p.append("<table><tr><th>점검</th><th>직전 발견 사항</th><th>확인</th><th>근거 eventID</th><th>검토자 메모</th></tr>")
            for t in rem["transitions"]:
                evs = "<br>".join("%s %s %s" % (e(x["event_name"]), e(x["event_id"]), e(x["event_time"])) for x in t["evidence_events"])
                p.append("<tr><td>%s</td><td>%s</td><td>%s</td><td class='mono'>%s</td><td>%s</td></tr>" % (
                    e(t["check_id"]), e(t["previous_message"]),
                    "CloudTrail 근거 있음" if t["verification"] == "cloudtrail_matched" else "<span class='bad'>근거 없음, 검토 필요</span>",
                    evs or "-", e(t.get("reviewer_note") or "")))
            p.append("</table>")
        if rem.get("regressions"):
            p.append("<p class='bad'>양호→미흡으로 바뀐 점검: %s</p>" % e(", ".join(r["check_id"] for r in rem["regressions"])))

    # ---- 부록: 통제별 증적 ----
    p.append("<h2>부록 A. 통제별 증적</h2>")
    for c in doc.get("controls", []):
        p.append("<h3>%s %s</h3><p><span class='muted'>인증기준 요지(원문 아님):</span> %s<br>"
                 "<span class='muted'>자동 점검 범위 밖:</span> %s</p>" % (
                     e(c["control_id"]), e(c["name"]), e(c["criterion_summary"]), e("; ".join(c["manual_scope"]))))
        p.append("<table><tr><th>점검</th><th>판정</th><th>근거 원천 (source_id · API · RequestId · 응답 SHA-256)</th><th>감사인 재확인 방법</th></tr>")
        for x in c["checks"]:
            ck = checks[x["check_id"]]
            srcs = []
            for sid in ck["evidence"]["source_ids"][:12]:
                s = sources.get(sid, {})
                srcs.append("%s %s:%s @%s · %s · %s" % (sid, s.get("service"), s.get("operation"), s.get("region"),
                                                        s.get("request_id") or "-", (s.get("response_sha256") or "-")[:16]))
            more = len(ck["evidence"]["source_ids"]) - 12
            if more > 0:
                srcs.append("외 %d개" % more)
            evids = ck["evidence"]["cloudtrail_event_ids"]
            if evids:
                srcs.append("CloudTrail eventID %d개: %s%s" % (len(evids), ", ".join(evids[:5]), " …" if len(evids) > 5 else ""))
            p.append("<tr><td>%s %s</td><td>%s</td><td class='mono'>%s</td><td>%s</td></tr>" % (
                e(ck["check_id"]), e(ck["title"]), e(ck["status_label"]), "<br>".join(e(s) for s in srcs) or "-",
                e(ck["reverify"])))
        p.append("</table>")

    p.append("<h2>부록 B. 신뢰 수준</h2><table><tr><th>수준</th><th>의미</th></tr>")
    for k, val in (doc.get("trust_levels") or {}).items():
        p.append("<tr><td>%s</td><td>%s</td></tr>" % (e(k), e(val)))
    p.append("</table><p class='muted'>원본 응답은 증적 JSON 의 sources 에 있습니다. 해시 재계산: "
             "<span class='mono'>python -m iamcheck.verify run.json</span></p>")
    p.append("</body></html>")
    return "".join(p)


def to_pdf(html_text, path):
    try:
        from weasyprint import HTML  # 선택 의존성
    except ImportError:
        raise SystemExit("PDF 변환에는 weasyprint 가 필요합니다: pip install weasyprint")
    HTML(string=html_text).write_pdf(path)


def main(argv=None):
    ap = argparse.ArgumentParser(description="증적 JSON 으로 보고서 생성")
    ap.add_argument("run_json")
    ap.add_argument("-o", "--output", default="-")
    ap.add_argument("--pdf", action="store_true")
    a = ap.parse_args(argv)
    with open(a.run_json, encoding="utf-8") as f:
        doc = json.load(f)
    text = render_html(doc)
    if a.pdf:
        to_pdf(text, a.output)
    elif a.output == "-":
        sys.stdout.write(text)
    else:
        with open(a.output, "w", encoding="utf-8") as f:
            f.write(text)


if __name__ == "__main__":
    main()
