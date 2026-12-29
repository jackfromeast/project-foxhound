// |reftest| skip-if(!xulRuntime.shell) -- needs the stencils and modules of the shell
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The literals of tainted code have the taint of their characters, whichever way
// the code is compiled.

const one = (text) => String.tainted(text, "one");
const two = (text) => String.tainted(text, "two");

// Each literal with its text and its ranges, as [begin, end, source].
const LITERALS = [
  ['"' + one("all of it") + '"', "all of it", [[0, 9, "one"]]],
  ['"' + one("ab") + '"', "ab", [[0, 2, "one"]]],
  [one('"with quotes"'), "with quotes", [[0, 11, "one"]]],
  ['"a ' + one("one") + ' and ' + two("two") + '"', "a one and two", [[2, 5, "one"], [10, 13, "two"]]],
  ['"' + one("one") + two("two") + '"', "onetwo", [[0, 3, "one"], [3, 6, "two"]]],
  ['"' + one("on") + "e " + one("on") + 'e"', "one one", [[0, 2, "one"], [4, 6, "one"]]],
  // An escape has the taint of its first character.
  ['"' + one("\\x41\\u{1F600}\\n") + 'x"', "A\u{1F600}\nx", [[0, 4, "one"]]],
  ['"' + one("\\") + 'x41b"', "Ab", [[0, 1, "one"]]],
  ['"a' + one("\\\n") + 'b"', "ab", []],
  ['"' + one("\u{1F600}\u20ac") + '\u20ac"', "\u{1F600}\u20ac\u20ac", [[0, 3, "one"]]],
  ["`" + one("line\nline") + "`", "line\nline", [[0, 9, "one"]]],
  ['"no taint"', "no taint", []],
  ['({key: "' + one("value of a key") + '"}).key', "value of a key", [[0, 14, "one"]]],
];
const CODE = "globalThis.answer = [" + LITERALS.map(([code]) => code).join(", ") + "];";

function check(way, compile, hasTaint = true) {
  globalThis.answer = null;
  compile(CODE);
  assertEq(answer.length, LITERALS.length, way);
  LITERALS.forEach(([code, text, ranges], i) => {
    assertEq(answer[i], text, `${way}: ${code}`);
    const found = answer[i].taint.map(({begin, end, flow}) => [begin, end, sourceOf(flow)]);
    assertEq(JSON.stringify(found), JSON.stringify(hasTaint ? ranges : []), `${way}: ${code}`);
  });
}

function sourceOf(flow) {
  return flow.map(({operation}) => operation).find((operation) => operation === "one" || operation === "two");
}

function runModule(module) {
  moduleLink(module);
  moduleEvaluate(module);
}

check("eval", (code) => (0, eval)(code));
check("Function", (code) => new Function(code)());
check("stencil", (code) => evalStencil(compileToStencil(code)));
check("module", (code) => runModule(parseModule(code)));
check("module stencil", (code) => runModule(instantiateModuleStencil(compileToStencil(code, {module: true}))));
if (helperThreadCount() > 0) {
  check("another thread", (code) => evalStencil(finishOffThreadStencil(offThreadCompileToStencil(code))));
}

// The bytecode cache keeps the texts and no taint.
check("cache", (code) => evalStencilXDR(compileToStencilXDR(code)), false);

// One stencil gives each of its runs the same taint.
const stencil = compileToStencil(CODE);
check("first run", () => evalStencil(stencil));
const [first] = answer;
check("second run", () => evalStencil(stencil));
assertEq(first.taint[0].flow.length, answer[0].taint[0].flow.length);

// The name of a source can have characters that are not ASCII. The engine used to
// end here.
for (const name of ["caf\u00e9", "\u00ff"]) {
  const [text] = (0, eval)(String.tainted('0, ["a literal"]', name));
  assertEq(text, "a literal");
  assertEq(text.taint.length, 1);
}

// Two literals of one text stay two pieces when they are joined. (eval reads a
// text that begins with a bracket as JSON, without the parser.)
const [left, right] = (0, eval)(one('0, ["left side, ", "right side"]'));
const joined = left + right;
assertEq(joined.taint.map(({begin, end}) => `${begin}-${end}`).join(), "0-11,11-21");
assertEq(joined.taint.map(({flow}) => flow.find(({operation}) => operation === "concat").arguments[2]).join(), "tainted:LR:L,tainted:LR:R");

if (typeof reportCompare === "function")
  reportCompare(true, true);
