"""판정 엔진 A — 선언형 규칙 해석기.

docs/rule-schema.md 의 의미를 그대로 구현한다. engine/html/judge.js 와 결과가
한 글자라도 다르면 tests/test_engine_parity.py 가 실패한다. 한쪽을 고치면 다른 쪽도 고칠 것.
"""

from __future__ import annotations

import re
from typing import Any, Mapping, Sequence, TypedDict

RESULTS = ("양호", "취약", "인터뷰", "N/A")

_NUM_RE = re.compile(r"^-?[0-9]+(\.[0-9]+)?$")
_MISSING = object()


class RuleResult(TypedDict, total=False):
    id: str
    title: str
    severity: str
    result: str
    matched: str
    evidence: dict[str, Any]
    original_result: str
    exception_reason: str


def norm(v: Any) -> str:
    """스칼라 정규화 — JS 쪽 norm() 과 동일해야 한다."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if v.is_integer():
            return str(int(v))
        return repr(v)
    return str(v)


def _is_scalar(v: Any) -> bool:
    return isinstance(v, (str, int, float, bool))


def _num(v: Any) -> float | None:
    if not _is_scalar(v):
        return None
    s = norm(v)
    if not _NUM_RE.match(s):
        return None
    return float(s)


def _perm(v: Any) -> int | None:
    if not _is_scalar(v):
        return None
    s = norm(v)
    if not re.match(r"^[0-7]{3,4}$", s):
        return None
    return int(s, 8)


def _cmp_str(v: Any, ignore_case: bool) -> str:
    s = norm(v)
    return s.lower() if ignore_case else s


def _eval_leaf(cond: Mapping[str, Any], value: Any) -> bool:
    ic = bool(cond.get("ignore_case", False))
    absent = value is _MISSING or value is None

    if "missing" in cond:
        return absent if cond["missing"] else not absent
    if absent:
        return False

    is_list = isinstance(value, list)
    scalar = _is_scalar(value)

    if "equals" in cond:
        return scalar and _cmp_str(value, ic) == _cmp_str(cond["equals"], ic)
    if "not_equals" in cond:
        return scalar and _cmp_str(value, ic) != _cmp_str(cond["not_equals"], ic)
    if "in" in cond:
        return scalar and _cmp_str(value, ic) in [_cmp_str(x, ic) for x in cond["in"]]
    if "not_in" in cond:
        return scalar and _cmp_str(value, ic) not in [_cmp_str(x, ic) for x in cond["not_in"]]
    if "regex" in cond:
        return scalar and re.search(cond["regex"], norm(value), re.IGNORECASE if ic else 0) is not None
    if "not_regex" in cond:
        return scalar and re.search(cond["not_regex"], norm(value), re.IGNORECASE if ic else 0) is None
    for op in ("gt", "ge", "lt", "le"):
        if op in cond:
            a, b = _num(value), _num(cond[op])
            if a is None or b is None:
                return False
            return {"gt": a > b, "ge": a >= b, "lt": a < b, "le": a <= b}[op]
    if "perm_exceeds" in cond:
        mode, allowed = _perm(value), _perm(cond["perm_exceeds"])
        if mode is None or allowed is None:
            return False
        return (mode & ~allowed) != 0
    if "count_gt" in cond:
        return is_list and len(value) > int(cond["count_gt"])
    if "count_lt" in cond:
        return is_list and len(value) < int(cond["count_lt"])
    if "contains" in cond:
        return is_list and _cmp_str(cond["contains"], ic) in [
            _cmp_str(x, ic) for x in value if _is_scalar(x)
        ]
    if "not_contains" in cond:
        return is_list and _cmp_str(cond["not_contains"], ic) not in [
            _cmp_str(x, ic) for x in value if _is_scalar(x)
        ]
    if "has_duplicates" in cond:
        if not is_list:
            return False
        field = cond["has_duplicates"]
        seen: set[str] = set()
        for item in value:
            v = item if field == "." else (item.get(field, _MISSING) if isinstance(item, dict) else _MISSING)
            if v is _MISSING or v is None or not _is_scalar(v):
                continue
            k = norm(v)
            if k in seen:
                return True
            seen.add(k)
        return False
    raise ValueError(f"알 수 없는 연산자: {sorted(cond)}")


def _lookup_field(item: Any, field: str) -> Any:
    if field == ".":
        return item
    if isinstance(item, dict):
        return item.get(field, _MISSING)
    return _MISSING


def evaluate(cond: Mapping[str, Any], facts: Mapping[str, Any], item: Any = _MISSING) -> bool:
    if "all" in cond:
        return all(evaluate(c, facts, item) for c in cond["all"])
    if "any" in cond:
        return any(evaluate(c, facts, item) for c in cond["any"])
    if "not" in cond:
        return not evaluate(cond["not"], facts, item)
    if "any_item" in cond or "all_items" in cond:
        spec = cond.get("any_item") or cond.get("all_items")
        items = facts.get(spec["key"], _MISSING)
        if not isinstance(items, list):
            return False
        results = (evaluate(spec["where"], facts, it) for it in items)
        return any(results) if "any_item" in cond else all(results)
    if "key" in cond:
        return _eval_leaf(cond, facts.get(cond["key"], _MISSING))
    if "field" in cond:
        return _eval_leaf(cond, _lookup_field(item, cond["field"]))
    raise ValueError(f"조건 형식 오류: {sorted(cond)}")


def judge_rule(rule: Mapping[str, Any], doc: Mapping[str, Any]) -> RuleResult:
    facts = doc.get("facts") or {}
    evidence = {k: facts.get(k) for k in rule.get("collect", [])}
    out: RuleResult = {
        "id": rule["id"],
        "title": rule["title"],
        "severity": rule["severity"],
        "evidence": evidence,
    }
    if doc.get("platform") not in rule["platform"]:
        out.update(result="N/A", matched="platform")
        return out
    j = rule["judge"]
    for step, result in (("na_if", "N/A"), ("vulnerable_if", "취약"), ("interview_if", "인터뷰")):
        if step in j and evaluate(j[step], facts):
            out.update(result=result, matched=step)
            return out
    out.update(result="양호", matched="default")
    return out


def judge_all(rules: Sequence[Mapping[str, Any]], doc: Mapping[str, Any]) -> list[RuleResult]:
    return [judge_rule(r, doc) for r in sorted(rules, key=lambda r: r["id"])]


def apply_exceptions(
    results: list[RuleResult], exceptions: Sequence[Mapping[str, Any]], hostname: str | None
) -> list[RuleResult]:
    """담당자가 적은 예외 사유를 적용한다. 같은 id 에 여러 개면 마지막 것이 이긴다."""
    out: list[RuleResult] = []
    for r in results:
        r = dict(r)  # type: ignore[assignment]
        for ex in exceptions:
            if ex.get("id") != r["id"]:
                continue
            if ex.get("host") not in (None, "") and ex.get("host") != hostname:
                continue
            if "original_result" not in r:
                r["original_result"] = r["result"]
            r["result"] = ex["result"]
            r["exception_reason"] = ex["reason"]
        out.append(r)  # type: ignore[arg-type]
    return out
