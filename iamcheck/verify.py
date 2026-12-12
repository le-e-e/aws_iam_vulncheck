"""증적 JSON 해시 재계산 (감사인용).

    python -m iamcheck.verify run.json [previous_run.json]

두 번째 파일을 주면 체인(이번 문서의 chain.previous_run.content_sha256)도 대조한다.
"""
import json
import sys

from .evidence import verify_document


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print(__doc__)
        return 2
    with open(argv[0], encoding="utf-8") as f:
        doc = json.load(f)
    v = verify_document(doc)
    print("문서 해시: %s" % v["actual"])
    print("기록된 해시: %s" % v["claimed"])
    print("일치" if v["match"] else "불일치")
    ok = v["match"]
    if len(argv) > 1:
        with open(argv[1], encoding="utf-8") as f:
            prev = json.load(f)
        pv = verify_document(prev)
        linked = ((doc.get("chain") or {}).get("previous_run") or {}).get("content_sha256")
        chain_ok = pv["match"] and linked == pv["actual"]
        print("체인: %s" % ("직전 문서와 연결 확인" if chain_ok else "연결 불일치"))
        ok = ok and chain_ok
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
