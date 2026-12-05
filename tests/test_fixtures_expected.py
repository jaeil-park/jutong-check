"""모든 픽스처가 파일 이름이 말하는 결과로 판정되는지 (엔진 A 기준)."""

import pytest

from check_secrets import find_secrets
from helpers import RULES_DIR, expected_for, fixture_files, load_json
from jutong_check import judge_all, judge_rule
from jutong_check.rules import load_rules

RULES = {r["id"]: r for r in load_rules(RULES_DIR)}
FILES = fixture_files()


@pytest.mark.parametrize("path", FILES, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_fixture_expected_result(path):
    target, expected = expected_for(path)
    doc = load_json(path)
    if target == "_all":
        for r in judge_all(list(RULES.values()), doc):
            assert r["result"] == expected, f"{r['id']}: {r['result']} != {expected}"
    else:
        r = judge_rule(RULES[target], doc)
        assert r["result"] == expected, f"{target} {path.name}: {r['result']} ({r['matched']}) != {expected}"


@pytest.mark.parametrize("path", FILES, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_fixture_has_no_secrets(path):
    assert find_secrets(load_json(path)) == []


def test_fixtures_are_synthetic():
    """회사 실데이터 유입 방지: 픽스처 호스트 이름은 fixture- 로 시작해야 한다."""
    for p in FILES:
        host = (load_json(p).get("host") or {}).get("hostname", "")
        assert host.startswith("fixture-"), f"{p}: 실서버 수집본은 마스킹 후 hostname 을 fixture-… 로 바꿀 것"


def test_secret_checker_catches_hash():
    assert find_secrets({"facts": {"x": "$6$abcd$efghijklmnop"}})  # CI 가짜 값
    assert find_secrets({"facts": {"db.password": "hunter2"}})
    assert find_secrets({"facts": {"passwd.entries": [{"name": "a", "pw": "abc123"}]}})
    assert find_secrets({"facts": {"db.password": "<set>"}}) == []
