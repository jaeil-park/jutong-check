"""엔진 A(Python)와 엔진 B(HTML/JS)가 모든 픽스처에서 똑같이 판정하는지.

결과·matched·근거(evidence)·예외 적용까지 객체 단위로 비교한다.
CI 에서는 JUTONG_REQUIRE_NODE=1 로 node 가 없으면 실패하게 한다.
"""

import copy
import json

import pytest

from helpers import RULES_DIR, fixture_files, load_json, run_engine_b
from jutong_check import apply_exceptions, evaluate, judge_all
from jutong_check.rules import load_rules

RULES = load_rules(RULES_DIR)
FILES = fixture_files()
EXCEPTION_SETS = [
    [],
    [{"id": "U-07", "result": "양호", "reason": "인쇄 서버라 lp 필요"},
     {"id": "U-02", "host": "fixture-host", "result": "양호", "reason": "보완 통제"},
     {"id": "U-05", "host": "다른-서버", "result": "양호", "reason": "적용되면 안 됨"},
     {"id": "U-07", "result": "인터뷰", "reason": "같은 id 두 번 — 마지막이 이김"}],
]


def _cases():
    cases = []
    for p in FILES:
        doc = load_json(p)
        host = (doc.get("host") or {}).get("hostname")
        for ex in EXCEPTION_SETS:
            cases.append({"name": f"{p.parent.name}/{p.stem}", "doc": doc, "exceptions": ex, "host": host})
    return cases


def test_engines_agree_on_all_fixtures():
    cases = _cases()
    b_all = run_engine_b(RULES, [{k: c[k] for k in ("doc", "exceptions", "host")} for c in cases])
    assert len(b_all) == len(cases)
    diffs = []
    for c, b in zip(cases, b_all):
        a = apply_exceptions(judge_all(RULES, c["doc"]), c["exceptions"], c["host"])
        # JSON 왕복으로 양쪽을 같은 표현으로 맞춘다 (튜플·키 순서 차이 제거)
        a = json.loads(json.dumps(a, ensure_ascii=False, sort_keys=True))
        b = json.loads(json.dumps(b, ensure_ascii=False, sort_keys=True))
        if a != b:
            for ra, rb in zip(a, b):
                if ra != rb:
                    diffs.append(f"{c['name']} ex={len(c['exceptions'])} {ra.get('id')}: A={ra} B={rb}")
    assert not diffs, "\n".join(diffs[:20])


# 연산자 경계값: 규칙에 아직 안 쓰인 연산자도 두 엔진이 같은지 직접 비교
OPERATOR_CASES = [
    ({"key": "v", "equals": "1"}, [1, "1", 1.0, True, "01", None, [1]]),
    ({"key": "v", "equals": "true"}, [True, "true", "True", 1]),
    ({"key": "v", "equals": "TRUE", "ignore_case": True}, [True, "true", "True"]),
    ({"key": "v", "not_equals": "no"}, ["no", "yes", None, ["no"]]),
    ({"key": "v", "in": ["a", 1]}, ["a", "A", 1, "1", 1.5, None]),
    ({"key": "v", "not_in": ["a"]}, ["a", "b", None, []]),
    ({"key": "v", "regex": "^ab+c$"}, ["abbc", "ac", "xabc", 123, None]),
    ({"key": "v", "regex": "^AB", "ignore_case": True}, ["abc", "xab"]),
    ({"key": "v", "not_regex": "(nologin|false)$"}, ["/sbin/nologin", "/bin/bash", None]),
    ({"key": "v", "gt": 8}, [9, 8, "9", "8.5", "abc", "", True, None, -1, "1e3"]),
    ({"key": "v", "ge": 8}, [8, "8", 7.99]),
    ({"key": "v", "lt": 1}, [0, "0", "-1", 1, "x"]),
    ({"key": "v", "le": 0.5}, [0.5, "0.5", 0.6]),
    ({"key": "v", "perm_exceeds": "644"}, ["644", "600", "664", "4755", "0644", "abc", 644, "888"]),
    ({"key": "v", "perm_exceeds": "4750"}, ["4750", "4755", "750", "2750", "6750"]),
    ({"key": "v", "count_gt": 1}, [[], [1], [1, 2], "ab", None]),
    ({"key": "v", "count_lt": 1}, [[], [1], None]),
    ({"key": "v", "contains": "root"}, [["root"], ["ROOT"], [], "root", None, [{"n": "root"}]]),
    ({"key": "v", "contains": "ROOT", "ignore_case": True}, [["root"]]),
    ({"key": "v", "not_contains": "root"}, [["root"], ["a"], [], None]),
    ({"key": "v", "has_duplicates": "."}, [[1, 2], [1, "1"], [True, "true"], [], None, "aa"]),
    ({"key": "v", "has_duplicates": "uid"}, [[{"uid": 1}, {"uid": 1}], [{"uid": 1}, {"uid": 2}],
                                             [{"uid": None}, {"uid": None}], [{}, {}], [1, 1]]),
    ({"key": "v", "missing": True}, [None, 0, "", [], False]),
    ({"key": "v", "missing": False}, [None, 0, ""]),
    ({"not": {"key": "v", "equals": "a"}}, ["a", "b", None]),
    ({"any_item": {"key": "v", "where": {"field": ".", "equals": 0}}}, [[0, 1], [1], [], None, "0"]),
    ({"all_items": {"key": "v", "where": {"field": "s", "regex": "nologin$"}}},
     [[{"s": "/sbin/nologin"}], [{"s": "/bin/sh"}], [], [{}], None]),
    ({"any_item": {"key": "v", "where": {"all": [{"field": "a", "equals": 1}, {"field": "b", "missing": True}]}}},
     [[{"a": 1}], [{"a": 1, "b": 2}], [{"a": 1, "b": None}]]),
]


@pytest.mark.parametrize("cond,values", OPERATOR_CASES, ids=lambda x: json.dumps(x, ensure_ascii=False)[:40])
def test_operators_agree(cond, values):
    rule = {"id": "U-99", "title": "t", "severity": "상", "platform": ["linux"], "collect": ["v"],
            "judge": {"vulnerable_if": cond}}
    cases = []
    for v in values:
        facts = {} if v is None else {"v": v}
        cases.append({"doc": {"platform": "linux", "facts": facts}, "exceptions": [], "host": None})
        cases.append({"doc": {"platform": "linux", "facts": {"v": None}}, "exceptions": [], "host": None})
    b = run_engine_b([rule], cases)
    for c, rb in zip(cases, b):
        a_res = "취약" if evaluate(cond, c["doc"]["facts"]) else "양호"
        assert rb[0]["result"] == a_res, f"{cond} v={c['doc']['facts']}: A={a_res} B={rb[0]['result']}"
