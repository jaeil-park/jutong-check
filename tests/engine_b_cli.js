// 테스트용: 엔진 B(engine/html/judge.js)를 Node 로 돌린다.
// 표준입력: {"rules": [...], "cases": [{"doc": {...}, "exceptions": [...], "host": "..."}]}
// 표준출력: [[결과...], ...]  (cases 순서대로)
"use strict";
const path = require("path");
const J = require(path.join(__dirname, "..", "engine", "html", "judge.js"));

let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (c) => (input += c));
process.stdin.on("end", () => {
  const { rules, cases } = JSON.parse(input);
  const out = cases.map((c) => J.applyExceptions(J.judgeAll(rules, c.doc), c.exceptions || [], c.host));
  process.stdout.write(JSON.stringify(out));
});
