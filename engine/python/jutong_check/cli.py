"""명령줄: jutong-check judge <수집결과.json>... --rules <규칙 폴더>"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

import yaml

from . import __version__
from .judge import apply_exceptions, judge_all
from .rules import RuleError, load_rules, validate_exceptions

def ensure_utf8_output() -> None:
    """콘솔 인코딩이 한글을 못 쓰면(영문 Windows 의 cp1252 등) 표준출력·오류를 UTF-8 로 바꾼다.
    한국어 Windows(cp949) 콘솔은 그대로 둔다."""
    for stream in (sys.stdout, sys.stderr):
        enc = getattr(stream, "encoding", None) or "ascii"
        try:
            "판정".encode(enc)
        except (UnicodeEncodeError, LookupError):
            reconf = getattr(stream, "reconfigure", None)
            if reconf:
                reconf(encoding="utf-8", errors="replace")


NOTICE = "KISA 공식 도구 아님 — 결과는 담당자 검토용 (KISA 상세가이드 2025-12-24 참고, 독자 작성)"


def _load_doc(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8-sig") as fh:
        doc = json.load(fh)
    if not isinstance(doc, dict) or doc.get("schema") != 1 or not isinstance(doc.get("facts"), dict):
        raise ValueError(f"{path}: 수집 결과 형식이 아님 (schema 1, facts 필요)")
    return doc


def _table(host: str, results: list[dict[str, Any]]) -> str:
    lines = [f"# {host}"]
    for r in results:
        mark = f"  (예외: {r['original_result']} → {r['result']}, 사유: {r['exception_reason']})" \
            if "exception_reason" in r else ""
        lines.append(f"{r['id']:<7} {r['result']:<4} [{r['severity']}] {r['title']}{mark}")
    counts: dict[str, int] = {}
    for r in results:
        counts[r["result"]] = counts.get(r["result"], 0) + 1
    lines.append("합계: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    return "\n".join(lines)


def cmd_judge(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules)
    exceptions: list[dict[str, Any]] = []
    if args.exceptions:
        with open(args.exceptions, encoding="utf-8") as fh:
            exceptions = validate_exceptions(yaml.safe_load(fh), args.exceptions)
    reports = []
    for p in args.inputs:
        doc = _load_doc(Path(p))
        host = (doc.get("host") or {}).get("hostname") or Path(p).stem
        results = apply_exceptions(judge_all(rules, doc), exceptions, host)
        reports.append({"source": str(p), "host": host, "platform": doc.get("platform"),
                        "results": results})
    if args.format == "json":
        json.dump({"notice": NOTICE, "engine": f"python/{__version__}", "reports": reports},
                  sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        print(NOTICE)
        for rep in reports:
            print()
            print(_table(rep["host"], rep["results"]))
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules)
    print(f"규칙 {len(rules)}개 검사 통과")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    ensure_utf8_output()
    ap = argparse.ArgumentParser(prog="jutong-check", description=NOTICE)
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    j = sub.add_parser("judge", help="수집 결과를 판정")
    j.add_argument("inputs", nargs="+", help="collect.sh / collect.ps1 결과 JSON")
    j.add_argument("--rules", default="rules", help="규칙 폴더 (기본: ./rules)")
    j.add_argument("--exceptions", help="예외 사유 YAML")
    j.add_argument("--format", choices=["table", "json"], default="table")
    j.set_defaults(func=cmd_judge)

    v = sub.add_parser("validate", help="규칙 파일 검사")
    v.add_argument("--rules", default="rules")
    v.set_defaults(func=cmd_validate)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except (RuleError, ValueError, OSError) as e:
        print(f"오류: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
