"""수집 결과·픽스처에 비밀값이 들어 있지 않은지 검사한다.

    python tests/check_secrets.py <결과.json>...
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Iterator

# crypt 해시($1$ $5$ $6$ $y$ $2b$ 등)와 13자 DES 해시처럼 생긴 값
HASH_RE = re.compile(r"\$(1|2[abxy]?|5|6|y|gy|7|sha1|md5)\$[^\s\"]{4,}")
SECRET_KEY_RE = re.compile(r"(password|passwd|secret|token|credential|apikey|api_key|private)", re.I)
# 비밀번호 칸 표시·정책 숫자처럼 비밀이 아닌 값을 담는 키
ALLOWED_SECRET_KEYS = re.compile(
    r"^(passwd\.entries|pw|password_required|password_expires|net_accounts\.[a-z_]*password[a-z_]*|"
    r"login_defs\.pass_[a-z_]+)$")
SAFE_MARKERS = {"<set>", "", "x", "hash", "empty", "other"}


def _walk(node: Any, key: str = "") -> Iterator[tuple[str, Any]]:
    if isinstance(node, dict):
        for k, v in node.items():
            yield k, v
            yield from _walk(v, k)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v, key)


def find_secrets(doc: Any) -> list[str]:
    problems: list[str] = []
    text = json.dumps(doc, ensure_ascii=False)
    for m in HASH_RE.finditer(text):
        problems.append(f"해시처럼 보이는 값: {m.group(0)[:12]}…")
    for k, v in _walk(doc):
        leaf = k.split(".")[-1]
        if SECRET_KEY_RE.search(k) and not ALLOWED_SECRET_KEYS.match(k) and not ALLOWED_SECRET_KEYS.match(leaf):
            if isinstance(v, str) and v not in SAFE_MARKERS:
                problems.append(f"비밀값 키 {k!r} 에 값이 들어 있음 (값 대신 '<set>' 을 쓸 것)")
        if k == "pw" and v not in SAFE_MARKERS:
            problems.append(f"passwd 비밀번호 칸은 x/hash/empty/other 표시만 허용: {str(v)[:6]}…")
    return problems


def main(argv: list[str]) -> int:
    for stream in (sys.stdout, sys.stderr):  # 영문 Windows(cp1252) 콘솔에서 한글 출력이 죽지 않게
        try:
            "판정".encode(getattr(stream, "encoding", None) or "ascii")
        except (UnicodeEncodeError, LookupError):
            stream.reconfigure(encoding="utf-8", errors="replace")
    bad = 0
    for p in argv:
        doc = json.loads(Path(p).read_text(encoding="utf-8-sig"))
        for prob in find_secrets(doc):
            print(f"{p}: {prob}")
            bad += 1
    print(f"비밀값 검사: 파일 {len(argv)}개, 문제 {bad}건")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
