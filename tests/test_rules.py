"""규칙 파일 검사 — 스키마·항목표 일치·픽스처 존재."""

import copy
import csv

import pytest

from helpers import FIXTURES, ROOT, RULES_DIR, expected_for
from jutong_check.rules import RuleError, load_rules, validate_exceptions, validate_rule

RULES = load_rules(RULES_DIR)
ITEMS = {r["code"]: r for r in csv.DictReader(open(ROOT / "docs" / "items-2026.csv", encoding="utf-8"))}


def test_rules_loaded():
    assert [r["id"] for r in RULES] == [f"U-{i:02d}" for i in range(1, 11)]


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r["id"])
def test_rule_matches_item_table(rule):
    item = ITEMS[rule["id"]]
    assert rule["title"] == item["title"], "제목은 docs/items-2026.csv 의 짧은 제목과 같아야 함"
    assert rule["severity"] == item["severity"]
    assert rule["category"] == item["category"]
    assert rule["guide_version"] == "2025-12-24"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r["id"])
def test_rule_has_good_and_bad_fixtures(rule):
    d = FIXTURES / rule["id"]
    results = {expected_for(p)[1] for p in d.glob("*.json")}
    assert "양호" in results, f"{rule['id']}: good-*.json 픽스처 필요"
    bad = {"취약", "인터뷰"} & results
    assert bad, f"{rule['id']}: vuln-*.json 또는 interview-*.json 픽스처 필요"
    if "vulnerable_if" in rule["judge"]:
        assert "취약" in results, f"{rule['id']}: 취약 조건이 있으면 vuln-*.json 픽스처 필요"
    if "interview_if" in rule["judge"]:
        assert "인터뷰" in results, f"{rule['id']}: 인터뷰 조건이 있으면 interview-*.json 픽스처 필요"
    if "na_if" in rule["judge"]:
        assert "N/A" in results, f"{rule['id']}: N/A 조건이 있으면 na-*.json 픽스처 필요"


def test_fixture_dirs_are_known_rules():
    ids = {r["id"] for r in RULES} | {"_all"}
    for d in FIXTURES.iterdir():
        assert d.name in ids, f"tests/fixtures/{d.name} 에 해당하는 규칙이 없음"


GOOD = copy.deepcopy(RULES[0])


def _bad(**patch):
    r = copy.deepcopy(GOOD)
    for k, v in patch.items():
        if v is None:
            r.pop(k)
        else:
            r[k] = v
    return r


@pytest.mark.parametrize("rule,msg", [
    (_bad(severity="높음"), "severity"),
    (_bad(guide_version=None), "필수"),
    (_bad(script="rm -rf /"), "모르는 필드"),
    (_bad(id="U-1"), "id"),
    (_bad(platform=["solaris"]), "platform"),
    (_bad(judge={"vulnerable_if": {"key": "sshd.installed", "exec": "x"}}), "모르는 키"),
    (_bad(judge={"vulnerable_if": {"key": "sshd.installed", "equals": 1, "in": [1]}}), "정확히 하나"),
    (_bad(judge={"vulnerable_if": {"key": "not.collected", "equals": 1}}), "collect"),
    (_bad(judge={"vulnerable_if": {"key": "sshd.permitrootlogin", "regex": "(?=x)"}}), "정규식"),
    (_bad(judge={"vulnerable_if": {"key": "sshd.permitrootlogin", "regex": "\\d+"}}), "정규식"),
    (_bad(judge={"vulnerable_if": {"field": "uid", "equals": 0}}), "field"),
    (_bad(judge={"maybe_if": {"key": "sshd.installed", "equals": True}}), "judge"),
    (_bad(judge={"vulnerable_if": {"key": "sshd.installed", "gt": "8"}}), "숫자"),
    (_bad(remediation="  "), "remediation"),
])
def test_validator_rejects(rule, msg):
    with pytest.raises(RuleError, match=msg):
        validate_rule(rule, "test")


def test_exceptions_need_reason():
    with pytest.raises(RuleError, match="reason"):
        validate_exceptions([{"id": "U-01", "result": "양호", "reason": ""}])
    with pytest.raises(RuleError, match="result"):
        validate_exceptions([{"id": "U-01", "result": "통과", "reason": "x"}])
    assert validate_exceptions([{"id": "U-01", "result": "양호", "reason": "보완 통제 있음"}])
