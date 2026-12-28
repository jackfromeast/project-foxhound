/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Most functions are compiled at their first call. Their literals have the taint
// of their characters in the code too, when an attacker can fill them.

const tainted = (text, source = "location.hash") => String.tainted(text, source);
const value = tainted("fxvalue");
const run = (code) => (0, eval)(`0, ${code}`);
const marksOf = (text) => `${text} ` + text.taint.map(({begin, end, flow}) =>
    `${begin}-${end} ${flow.at(-1).operation}`).join();
const VALUE = "fxvalue 0-7 location.hash";

assertEq(marksOf(run(`"${value}"`)), VALUE);
// Compiled at once, at its call and one deeper.
assertEq(marksOf(run(`(function () { return "${value}"; })()`)), VALUE);
assertEq(marksOf(run(`(function () { return function () { return "${value}"; }; })()`)()), VALUE);
assertEq(marksOf(run(`(function () { return function () { return () => "${value}"; }; })()`)()()), VALUE);
assertEq(marksOf(run(`(() => { function later() { return "${value}"; } return later; })()`)()), VALUE);
assertEq(marksOf(new Function(`function later() { return "${value}"; } return later()`)()), VALUE);

// Every kind of function, behind characters that move the places.
const KINDS = {
  "a function": `{ call: function () { return "a ${value} b"; } }`,
  "an arrow": `{ call: () => "a ${value} b" }`,
  "a method": `{ call() { return "a ${value} b"; } }`,
  "a getter": `{ get inner() { return "a ${value} b"; }, call() { return this.inner; } }`,
  "a class": `new class { call() { return "a ${value} b"; } }`,
  "a field": `new class { text = "a ${value} b"; call() { return this.text; } }`,
  "a default": `{ call(text = "a ${value} b") { return text; } }`,
  "a generator": `{ call() { return (function* () { yield "a ${value} b"; })().next().value; } }`,
  "a template": "{ call() { return `a " + value + " b`; } }",
  "an escape": `{ call() { return "\x61 ${value} b"; } }`,
};
for (const [name, code] of Object.entries(KINDS)) {
  const later = run(`"\u4e2d\u{1F600}", ${code}`);
  assertEq(marksOf(later.call()), "a fxvalue b 2-9 location.hash", name);
}

// The raw text of a template, plain and with the input before and behind a part.
for (const [template, expected] of [
  ["`plain`", "plain "],
  ["`" + value + "`", VALUE],
  ["`a ${1}" + value + "`", "a 1fxvalue 3-10 location.hash"],
  ["`" + value + "${1}`", "fxvalue1 0-7 location.hash"],
  ["`" + value + "${1}\\n" + value + "`", "fxvalue1\\nfxvalue 0-7 location.hash,10-17 location.hash"],
]) {
  assertEq(marksOf(run(`String.raw${template}`)), expected);
  assertEq(marksOf(run(`(() => () => String.raw${template})()`)()), expected);
  const strings = run(`(() => () => ((strings) => strings)${template})()`)();
  assertEq(strings.raw.map(marksOf).join(), run(`((strings) => strings)${template}`).raw.map(marksOf).join());
  assertEq(marksOf(strings.raw[0]), marksOf(strings[0]));
}

// Only the places that hold it, and each source for itself.
const three = run(`(() => () => ["own", "${value}", "fxvalue", "${tainted("fxvalue", "window.name")}"])()`)();
assertEq(three.map(marksOf).join(" | "), `own  | ${VALUE} | fxvalue  | fxvalue 0-7 window.name`);

// The code of a page that fetches it keeps no ranges for later.
const fetched = run(tainted(`(() => () => ["own", "`, "fetch.text()") + value + tainted(`"])()`, "fetch.text()"))();
assertEq(fetched.map(marksOf).join(" | "), `own  | ${VALUE}`);

// The engine can throw the code of a function away and compile it again.
if (typeof relazifyFunctions === "function") {
  const again = run(`(() => function () { return "${value}"; })()`);
  assertEq(marksOf(again()), VALUE);
  relazifyFunctions();
  assertEq(marksOf(again()), VALUE);
}

// Code whose ranges are no places in it means the same, when it runs later too.
{
  const code = `(() => () => ["fxvalue", String.raw\`fx\\n\r\n\`, "\u4e2d", (() => "inner")()])()`;
  const expected = String((0, eval)(code)());
  for (const source of ["location.hash", "fetch.text()"]) {
    for (const [place, misplaced] of misplacedTaints(code, source)) {
      const later = (0, eval)(misplaced);
      assertEq(String(later()), expected, place);
      if (typeof relazifyFunctions === "function") {
        relazifyFunctions();
        assertEq(String(later()), expected, place);
      }
    }
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
