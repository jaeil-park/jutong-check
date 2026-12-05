/*
 * 판정 엔진 B — 선언형 규칙 해석기 (브라우저·Node 공용, 의존성 없음).
 *
 * docs/rule-schema.md 의 의미를 그대로 구현한다. engine/python/jutong_check/judge.py 와
 * 결과가 한 글자라도 다르면 tests/test_engine_parity.py 가 실패한다. 한쪽을 고치면 다른 쪽도 고칠 것.
 * 규칙 형식 검사는 Python 쪽(rules.py)이 담당하고, 이 엔진은 검사를 통과한 규칙만 받는다.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.JutongJudge = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var RESULTS = ["양호", "취약", "인터뷰", "N/A"];
  var NUM_RE = /^-?[0-9]+(\.[0-9]+)?$/;
  var PERM_RE = /^[0-7]{3,4}$/;
  var MISSING = { missing: true };

  function has(o, k) {
    return Object.prototype.hasOwnProperty.call(o, k);
  }

  function isScalar(v) {
    return typeof v === "string" || typeof v === "number" || typeof v === "boolean";
  }

  // Python norm() 과 동일: 불리언 → true/false, 정수(또는 정수인 실수) → 10진 문자열
  function norm(v) {
    if (typeof v === "boolean") return v ? "true" : "false";
    if (typeof v === "number") {
      if (Number.isInteger(v)) return String(v);
      return String(v);
    }
    return String(v);
  }

  function num(v) {
    if (!isScalar(v)) return null;
    var s = norm(v);
    if (!NUM_RE.test(s)) return null;
    return parseFloat(s);
  }

  function perm(v) {
    if (!isScalar(v)) return null;
    var s = norm(v);
    if (!PERM_RE.test(s)) return null;
    return parseInt(s, 8);
  }

  function cmpStr(v, ic) {
    var s = norm(v);
    return ic ? s.toLowerCase() : s;
  }

  function evalLeaf(cond, value) {
    var ic = cond.ignore_case === true;
    var absent = value === MISSING || value === null || value === undefined;

    if (has(cond, "missing")) return cond.missing ? absent : !absent;
    if (absent) return false;

    var isList = Array.isArray(value);
    var scalar = isScalar(value);
    var i, a, b;

    if (has(cond, "equals")) return scalar && cmpStr(value, ic) === cmpStr(cond.equals, ic);
    if (has(cond, "not_equals")) return scalar && cmpStr(value, ic) !== cmpStr(cond.not_equals, ic);
    if (has(cond, "in") || has(cond, "not_in")) {
      if (!scalar) return false;
      var list = has(cond, "in") ? cond["in"] : cond.not_in;
      var s = cmpStr(value, ic);
      var found = false;
      for (i = 0; i < list.length; i++) if (cmpStr(list[i], ic) === s) found = true;
      return has(cond, "in") ? found : !found;
    }
    if (has(cond, "regex")) return scalar && new RegExp(cond.regex, ic ? "i" : "").test(norm(value));
    if (has(cond, "not_regex")) return scalar && !new RegExp(cond.not_regex, ic ? "i" : "").test(norm(value));
    var numOps = ["gt", "ge", "lt", "le"];
    for (i = 0; i < numOps.length; i++) {
      var op = numOps[i];
      if (has(cond, op)) {
        a = num(value);
        b = num(cond[op]);
        if (a === null || b === null) return false;
        if (op === "gt") return a > b;
        if (op === "ge") return a >= b;
        if (op === "lt") return a < b;
        return a <= b;
      }
    }
    if (has(cond, "perm_exceeds")) {
      a = perm(value);
      b = perm(cond.perm_exceeds);
      if (a === null || b === null) return false;
      return (a & ~b) !== 0;
    }
    if (has(cond, "count_gt")) return isList && value.length > cond.count_gt;
    if (has(cond, "count_lt")) return isList && value.length < cond.count_lt;
    if (has(cond, "contains") || has(cond, "not_contains")) {
      if (!isList) return false;
      var target = cmpStr(has(cond, "contains") ? cond.contains : cond.not_contains, ic);
      var hit = false;
      for (i = 0; i < value.length; i++) {
        if (isScalar(value[i]) && cmpStr(value[i], ic) === target) hit = true;
      }
      return has(cond, "contains") ? hit : !hit;
    }
    if (has(cond, "has_duplicates")) {
      if (!isList) return false;
      var field = cond.has_duplicates;
      var seen = {};
      for (i = 0; i < value.length; i++) {
        var it = value[i];
        var v = field === "." ? it : lookupField(it, field);
        if (v === MISSING || v === null || v === undefined || !isScalar(v)) continue;
        var k = "k" + norm(v);
        if (seen[k]) return true;
        seen[k] = true;
      }
      return false;
    }
    throw new Error("알 수 없는 연산자: " + Object.keys(cond).sort().join(","));
  }

  function lookupField(item, field) {
    if (field === ".") return item;
    if (item !== null && typeof item === "object" && !Array.isArray(item) && has(item, field)) {
      return item[field];
    }
    return MISSING;
  }

  function lookupKey(facts, key) {
    return has(facts, key) ? facts[key] : MISSING;
  }

  function evaluate(cond, facts, item) {
    var i;
    if (has(cond, "all")) {
      for (i = 0; i < cond.all.length; i++) if (!evaluate(cond.all[i], facts, item)) return false;
      return true;
    }
    if (has(cond, "any")) {
      for (i = 0; i < cond.any.length; i++) if (evaluate(cond.any[i], facts, item)) return true;
      return false;
    }
    if (has(cond, "not")) return !evaluate(cond.not, facts, item);
    if (has(cond, "any_item") || has(cond, "all_items")) {
      var anyMode = has(cond, "any_item");
      var spec = anyMode ? cond.any_item : cond.all_items;
      var items = lookupKey(facts, spec.key);
      if (!Array.isArray(items)) return false;
      for (i = 0; i < items.length; i++) {
        var r = evaluate(spec.where, facts, items[i]);
        if (anyMode && r) return true;
        if (!anyMode && !r) return false;
      }
      return !anyMode;
    }
    if (has(cond, "key")) return evalLeaf(cond, lookupKey(facts, cond.key));
    if (has(cond, "field")) return evalLeaf(cond, lookupField(item, cond.field));
    throw new Error("조건 형식 오류: " + Object.keys(cond).sort().join(","));
  }

  function judgeRule(rule, doc) {
    var facts = (doc && doc.facts) || {};
    var evidence = {};
    var collect = rule.collect || [];
    for (var i = 0; i < collect.length; i++) {
      evidence[collect[i]] = has(facts, collect[i]) ? facts[collect[i]] : null;
    }
    var out = { id: rule.id, title: rule.title, severity: rule.severity, evidence: evidence };
    if (rule.platform.indexOf(doc.platform) === -1) {
      out.result = "N/A";
      out.matched = "platform";
      return out;
    }
    var steps = [["na_if", "N/A"], ["vulnerable_if", "취약"], ["interview_if", "인터뷰"]];
    for (var s = 0; s < steps.length; s++) {
      var step = steps[s][0];
      if (has(rule.judge, step) && evaluate(rule.judge[step], facts)) {
        out.result = steps[s][1];
        out.matched = step;
        return out;
      }
    }
    out.result = "양호";
    out.matched = "default";
    return out;
  }

  function judgeAll(rules, doc) {
    var sorted = rules.slice().sort(function (a, b) {
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });
    return sorted.map(function (r) {
      return judgeRule(r, doc);
    });
  }

  function applyExceptions(results, exceptions, hostname) {
    return results.map(function (r0) {
      var r = JSON.parse(JSON.stringify(r0));
      for (var i = 0; i < exceptions.length; i++) {
        var ex = exceptions[i];
        if (ex.id !== r.id) continue;
        if (ex.host !== undefined && ex.host !== null && ex.host !== "" && ex.host !== hostname) continue;
        if (!has(r, "original_result")) r.original_result = r.result;
        r.result = ex.result;
        r.exception_reason = ex.reason;
      }
      return r;
    });
  }

  return {
    RESULTS: RESULTS,
    norm: norm,
    evaluate: evaluate,
    judgeRule: judgeRule,
    judgeAll: judgeAll,
    applyExceptions: applyExceptions,
  };
});
