"""단일 HTML 판정기(엔진 B) 만들기.

rules/*.yaml 을 엔진 A 의 검사기로 검사한 뒤 JSON 으로 바꿔 judge.js 와 함께
template.html 에 넣는다. 결과물은 외부 파일·네트워크 없이 브라우저 하나로 동작한다.

    python engine/html/build.py [--rules rules] [--out dist/jutong-check.html]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "engine" / "python"))

from jutong_check.rules import load_rules  # noqa: E402


def rules_json(rules_dir: Path) -> str:
    rules = load_rules(rules_dir)
    text = json.dumps(sorted(rules, key=lambda r: r["id"]), ensure_ascii=False, sort_keys=True)
    # <script> 안에 넣으므로 태그 종료로 읽힐 수 있는 문자열을 막는다
    return text.replace("</", "<\\/").replace("<!--", "<\\!--")


def build(rules_dir: Path, out: Path) -> Path:
    template = (HERE / "template.html").read_text(encoding="utf-8")
    judge_js = (HERE / "judge.js").read_text(encoding="utf-8")
    if "</script" in judge_js.lower():
        raise SystemExit("judge.js 안에 </script 문자열이 있으면 안 됨")
    html = template.replace("/*__JUDGE_JS__*/", judge_js, 1)
    html = html.replace("/*__RULES_JSON__*/", rules_json(rules_dir), 1)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8", newline="\n")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", default=str(ROOT / "rules"))
    ap.add_argument("--out", default=str(ROOT / "dist" / "jutong-check.html"))
    a = ap.parse_args()
    p = build(Path(a.rules), Path(a.out))
    print(f"작성: {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
