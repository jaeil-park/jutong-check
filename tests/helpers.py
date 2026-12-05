"""테스트 공용 도우미."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
FIXTURES = ROOT / "tests" / "fixtures"
PREFIX_RESULT = {"good": "양호", "vuln": "취약", "interview": "인터뷰", "na": "N/A"}


def fixture_files() -> list[Path]:
    return sorted(FIXTURES.rglob("*.json"))


def expected_for(path: Path) -> tuple[str, str]:
    """(대상 규칙 id 또는 '_all', 기대 결과) — 파일 이름 접두사로 기대 결과를 정한다."""
    prefix = path.stem.split("-", 1)[0]
    if prefix not in PREFIX_RESULT:
        raise ValueError(f"{path}: 픽스처 이름은 good-/vuln-/interview-/na- 로 시작해야 함")
    return path.parent.name, PREFIX_RESULT[prefix]


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def node_or_skip() -> str:
    node = shutil.which("node")
    if node is None:
        if os.environ.get("JUTONG_REQUIRE_NODE") == "1":
            pytest.fail("JUTONG_REQUIRE_NODE=1 인데 node 가 없음 — CI 에서는 엔진 B 비교를 건너뛸 수 없다")
        pytest.skip("node 없음 — 엔진 B 비교 건너뜀")
    return node


def run_engine_b(rules: list[dict[str, Any]], cases: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    node = node_or_skip()
    payload = json.dumps({"rules": rules, "cases": cases}, ensure_ascii=False).encode("utf-8")
    r = subprocess.run([node, str(ROOT / "tests" / "engine_b_cli.js")], input=payload,
                       capture_output=True, check=False)
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")
    return json.loads(r.stdout.decode("utf-8"))
