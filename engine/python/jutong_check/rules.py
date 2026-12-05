"""규칙 파일 읽기와 검사.

규칙 검사는 엔진이 공유하는 계약이다. 모르는 필드·연산자, 두 엔진이 다르게 해석할 수 있는
정규식 문법은 여기서 거부한다 (HTML 엔진은 이 검사를 통과한 규칙만 받는다).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable

import yaml

from .judge import RESULTS

REQUIRED = ("id", "guide_version", "title", "category", "severity", "platform",
            "collect", "judge", "rationale", "remediation")
OPTIONAL: tuple[str, ...] = ()
SEVERITIES = ("상", "중", "하")
PLATFORMS = ("linux", "windows")
JUDGE_STEPS = ("na_if", "vulnerable_if", "interview_if")

SCALAR_OPS = ("equals", "not_equals")
LIST_ARG_OPS = ("in", "not_in")
REGEX_OPS = ("regex", "not_regex")
NUM_OPS = ("gt", "ge", "lt", "le")
OTHER_OPS = ("missing", "perm_exceeds", "count_gt", "count_lt", "contains",
             "not_contains", "has_duplicates")
ALL_OPS = SCALAR_OPS + LIST_ARG_OPS + REGEX_OPS + NUM_OPS + OTHER_OPS

ID_RE = re.compile(r"^(U|W|WEB|D)-[0-9]{2}$")
GUIDE_VERSION_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
# 두 엔진이 다르게 읽는 정규식 문법: 전방/후방 탐색·이름 그룹·인라인 플래그·역참조·유니코드 의존 클래스
FORBIDDEN_REGEX = re.compile(r"\(\?|\\[1-9]|\\[dDwWsSbB]|\\[pPkAZz]")


class RuleError(ValueError):
    pass


def _err(where: str, msg: str) -> RuleError:
    return RuleError(f"{where}: {msg}")


def _is_scalar(v: Any) -> bool:
    return isinstance(v, (str, int, float, bool))


def validate_condition(cond: Any, where: str, in_item: bool = False) -> None:
    if not isinstance(cond, dict) or not cond:
        raise _err(where, "조건은 비어 있지 않은 매핑이어야 함")
    combos = [k for k in ("all", "any", "not", "any_item", "all_items") if k in cond]
    if combos:
        if len(cond) != 1:
            raise _err(where, f"조합 조건 {combos[0]} 은 다른 키와 함께 쓸 수 없음: {sorted(cond)}")
        k = combos[0]
        v = cond[k]
        if k in ("all", "any"):
            if not isinstance(v, list) or not v:
                raise _err(where, f"{k} 는 비어 있지 않은 목록이어야 함")
            for i, c in enumerate(v):
                validate_condition(c, f"{where}.{k}[{i}]", in_item)
        elif k == "not":
            validate_condition(v, f"{where}.not", in_item)
        else:
            if in_item:
                raise _err(where, f"{k} 를 항목 조건 안에 겹쳐 쓸 수 없음")
            if not isinstance(v, dict) or set(v) != {"key", "where"}:
                raise _err(where, f"{k} 는 key 와 where 만 가져야 함")
            if not isinstance(v["key"], str):
                raise _err(where, f"{k}.key 는 문자열")
            validate_condition(v["where"], f"{where}.{k}.where", in_item=True)
        return

    # 잎
    ref = [k for k in ("key", "field") if k in cond]
    if len(ref) != 1:
        raise _err(where, "잎 조건은 key 또는 field 하나를 가져야 함")
    if ref[0] == "field" and not in_item:
        raise _err(where, "field 는 any_item/all_items 의 where 안에서만 쓸 수 있음")
    if ref[0] == "key" and in_item:
        raise _err(where, "where 안에서는 key 대신 field 를 쓴다")
    if not isinstance(cond[ref[0]], str) or not cond[ref[0]]:
        raise _err(where, f"{ref[0]} 는 비어 있지 않은 문자열")
    ops = [k for k in cond if k in ALL_OPS]
    extra = set(cond) - set(ops) - {ref[0], "ignore_case"}
    if extra:
        raise _err(where, f"모르는 키: {sorted(extra)}")
    if len(ops) != 1:
        raise _err(where, f"연산자는 정확히 하나여야 함 (현재 {ops})")
    op, arg = ops[0], cond[ops[0]]
    if "ignore_case" in cond and not isinstance(cond["ignore_case"], bool):
        raise _err(where, "ignore_case 는 true/false")
    if op in SCALAR_OPS + ("contains", "not_contains"):
        if not _is_scalar(arg):
            raise _err(where, f"{op} 값은 스칼라")
    elif op in LIST_ARG_OPS:
        if not isinstance(arg, list) or not arg or not all(_is_scalar(x) for x in arg):
            raise _err(where, f"{op} 값은 스칼라 목록")
    elif op in REGEX_OPS:
        if not isinstance(arg, str):
            raise _err(where, f"{op} 값은 문자열")
        if FORBIDDEN_REGEX.search(arg):
            raise _err(where, f"두 엔진이 다르게 해석할 수 있는 정규식 문법: {arg!r}")
        try:
            re.compile(arg)
        except re.error as e:
            raise _err(where, f"정규식 오류: {e}") from e
    elif op in NUM_OPS:
        if isinstance(arg, bool) or not isinstance(arg, (int, float)):
            raise _err(where, f"{op} 값은 숫자")
    elif op == "missing":
        if not isinstance(arg, bool):
            raise _err(where, "missing 값은 true/false")
    elif op == "perm_exceeds":
        if not isinstance(arg, str) or not re.match(r"^[0-7]{3,4}$", arg):
            raise _err(where, 'perm_exceeds 값은 "644" 같은 8진 문자열')
    elif op in ("count_gt", "count_lt"):
        if isinstance(arg, bool) or not isinstance(arg, int):
            raise _err(where, f"{op} 값은 정수")
    elif op == "has_duplicates":
        if not isinstance(arg, str) or not arg:
            raise _err(where, "has_duplicates 값은 필드 이름 또는 '.'")


def validate_rule(rule: Any, source: str = "<rule>") -> None:
    if not isinstance(rule, dict):
        raise _err(source, "규칙은 매핑이어야 함")
    missing = [k for k in REQUIRED if k not in rule]
    if missing:
        raise _err(source, f"필수 필드 없음: {missing}")
    extra = set(rule) - set(REQUIRED) - set(OPTIONAL)
    if extra:
        raise _err(source, f"모르는 필드: {sorted(extra)}")
    if not isinstance(rule["id"], str) or not ID_RE.match(rule["id"]):
        raise _err(source, f"id 형식 오류: {rule['id']!r}")
    if not isinstance(rule["guide_version"], str) or not GUIDE_VERSION_RE.match(rule["guide_version"]):
        raise _err(source, "guide_version 은 'YYYY-MM-DD' 문자열 (YAML 에서 따옴표로 감쌀 것)")
    if rule["severity"] not in SEVERITIES:
        raise _err(source, f"severity 는 {SEVERITIES} 중 하나")
    for k in ("title", "category", "rationale", "remediation"):
        if not isinstance(rule[k], str) or not rule[k].strip():
            raise _err(source, f"{k} 는 비어 있지 않은 문자열")
    if (not isinstance(rule["platform"], list) or not rule["platform"]
            or any(p not in PLATFORMS for p in rule["platform"])):
        raise _err(source, f"platform 은 {PLATFORMS} 의 부분 목록")
    if not isinstance(rule["collect"], list) or not all(isinstance(x, str) for x in rule["collect"]):
        raise _err(source, "collect 는 문자열 목록")
    j = rule["judge"]
    if not isinstance(j, dict) or not j or set(j) - set(JUDGE_STEPS):
        raise _err(source, f"judge 는 {JUDGE_STEPS} 중 하나 이상만 가진다")
    for step in JUDGE_STEPS:
        if step in j:
            validate_condition(j[step], f"{source}:judge.{step}")
    for key in _condition_keys(j):
        if key not in rule["collect"]:
            raise _err(source, f"판정에 쓰는 키 {key!r} 가 collect 에 없음 (보고서 근거 누락)")


def _condition_keys(node: Any) -> Iterable[str]:
    if isinstance(node, dict):
        if "key" in node and isinstance(node["key"], str):
            yield node["key"]
        for v in node.values():
            yield from _condition_keys(v)
    elif isinstance(node, list):
        for v in node:
            yield from _condition_keys(v)


def load_rules(rules_dir: str | Path) -> list[dict[str, Any]]:
    root = Path(rules_dir)
    files = sorted(root.rglob("*.yaml"))
    if not files:
        raise RuleError(f"{root}: 규칙 파일이 없음")
    rules = []
    seen: set[str] = set()
    for f in files:
        with f.open(encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
        validate_rule(rule, str(f))
        if f.stem != rule["id"]:
            raise _err(str(f), f"파일 이름과 id({rule['id']})가 다름")
        if rule["id"] in seen:
            raise _err(str(f), f"id 중복: {rule['id']}")
        seen.add(rule["id"])
        rules.append(rule)
    return rules


def validate_exceptions(exceptions: Any, source: str = "<exceptions>") -> list[dict[str, Any]]:
    if exceptions is None:
        return []
    if not isinstance(exceptions, list):
        raise _err(source, "예외 파일은 목록이어야 함")
    for i, ex in enumerate(exceptions):
        w = f"{source}[{i}]"
        if not isinstance(ex, dict):
            raise _err(w, "매핑이어야 함")
        extra = set(ex) - {"id", "host", "result", "reason"}
        if extra:
            raise _err(w, f"모르는 필드: {sorted(extra)}")
        if not isinstance(ex.get("id"), str) or not ID_RE.match(ex["id"]):
            raise _err(w, "id 필수")
        if ex.get("result") not in RESULTS:
            raise _err(w, f"result 는 {RESULTS} 중 하나")
        if not isinstance(ex.get("reason"), str) or not ex["reason"].strip():
            raise _err(w, "reason 은 비어 있지 않은 문자열 (예외는 사유 없이 쓸 수 없음)")
    return exceptions
