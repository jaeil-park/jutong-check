"""단일 HTML 판정기 빌드 — 외부 자원 없이 한 파일인지."""

import re
import sys

from helpers import ROOT, RULES_DIR

sys.path.insert(0, str(ROOT / "engine" / "html"))
import build  # noqa: E402


def test_build_single_file(tmp_path):
    out = build.build(RULES_DIR, tmp_path / "jutong-check.html")
    html = out.read_text(encoding="utf-8")
    assert "/*__JUDGE_JS__*/" not in html and "/*__RULES_JSON__*/" not in html
    assert "JutongJudge" in html and '"U-10"' in html
    assert "KISA 공식 도구 아님" in html
    # 외부 스크립트·스타일·요청 금지 (폐쇄망·결과 유출 방지)
    assert not re.search(r"<script[^>]+src=", html)
    assert not re.search(r"<link[^>]+href=", html)
    assert not re.search(r"https?://", html.split("<script>", 1)[1]), "스크립트 안에 외부 주소가 있으면 안 됨"
    # 규칙 JSON 이 <script> 를 닫지 못하게 했는지
    body = html.split("var RULES = ", 1)[1]
    assert "</script" not in body.split(";\n", 1)[0].lower()
