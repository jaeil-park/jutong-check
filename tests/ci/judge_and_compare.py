"""CI: 실제 수집 결과 하나를 두 엔진으로 판정해 비교하고, 기대값·비밀값을 확인한다.

    python tests/ci/judge_and_compare.py <수집결과.json> [기대값.json]

실패 조건
- 수집 결과에 비밀값(해시 등)이 있음
- 엔진 A 와 엔진 B 결과가 다름
- 결과가 양호/취약/인터뷰/N/A 밖의 값
- 기대값 파일에 적힌 항목이 기대와 다름
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "engine" / "python"))
sys.path.insert(0, str(ROOT / "tests"))

from check_secrets import find_secrets  # noqa: E402
from jutong_check import RESULTS, judge_all  # noqa: E402
from jutong_check.rules import load_rules  # noqa: E402


def main(argv: list[str]) -> int:
    from jutong_check.cli import ensure_utf8_output
    ensure_utf8_output()
    os.environ.setdefault("JUTONG_REQUIRE_NODE", "1")
    from helpers import run_engine_b  # noqa: E402  (pytest 없이도 import 되도록 여기서)

    doc_path = Path(argv[0])
    doc = json.loads(doc_path.read_text(encoding="utf-8-sig"))
    rules = load_rules(ROOT / "rules")
    errors: list[str] = []

    errors += [f"비밀값: {p}" for p in find_secrets(doc)]

    a = judge_all(rules, doc)
    b = run_engine_b(rules, [{"doc": doc, "exceptions": [], "host": None}])[0]
    a_n = json.loads(json.dumps(a, ensure_ascii=False, sort_keys=True))
    b_n = json.loads(json.dumps(b, ensure_ascii=False, sort_keys=True))
    if a_n != b_n:
        for ra, rb in zip(a_n, b_n):
            if ra != rb:
                errors.append(f"엔진 불일치 {ra['id']}: A={ra['result']}/{ra['matched']} B={rb['result']}/{rb['matched']}")

    for r in a:
        if r["result"] not in RESULTS:
            errors.append(f"{r['id']}: 알 수 없는 결과 {r['result']}")
        print(f"{r['id']:<6} {r['result']:<4} ({r['matched']})")

    if len(argv) > 1:
        expected = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        got = {r["id"]: r["result"] for r in a}
        for rid, want in expected.items():
            if got.get(rid) != want:
                ev = next((r["evidence"] for r in a if r["id"] == rid), None)
                errors.append(f"기대값 불일치 {rid}: {got.get(rid)} != {want} 근거={json.dumps(ev, ensure_ascii=False)[:300]}")

    for e in errors:
        print("실패:", e)
    print(f"{doc_path.name}: 규칙 {len(a)}개, 문제 {len(errors)}건")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
