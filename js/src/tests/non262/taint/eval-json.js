// |reftest| skip-if(!xulRuntime.shell) -- stubs the window that reports go to
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Foxhound: eval parses a string that is JSON without compiling it. The eval
// sink reports such a string too, and every string once.

var captured = [];
var window = globalThis;
var parent = globalThis;
var location = {protocol: "http:", href: "http://test/"};
var document = {
  referrer: "",
  createEvent() {
    return {initCustomEvent(type, bubbles, cancelable, info) { this.info = info; }};
  },
};
globalThis.dispatchEvent = e => captured.push(e.info);

const indirectEval = eval;
const T = String.tainted("xy");

function assertReportedOnce(code, run) {
  captured.length = 0;
  const result = run(code);
  assertEq(captured.length, 1, code);
  assertEq(captured[0].sink, "eval");
  assertEq(captured[0].str, code);
  return result;
}

function directEval(code) {
  return eval(code);
}

function jsonIsReportedOnce() {
  for (const run of [directEval, indirectEval]) {
    assertEq(assertReportedOnce('({"a":"' + T + '"})', run).a, "xy");
    assertEq(assertReportedOnce('({"' + T + '":1})', run).xy, 1);
    assertEq(assertReportedOnce('["' + T + '"]', run)[0], "xy");
    assertEq(assertReportedOnce('("\u2028' + T + '")', run), "\u2028xy");
  }
}

function otherCodeIsReportedOnce() {
  for (const run of [directEval, indirectEval]) {
    assertEq(assertReportedOnce('({"a":"' + T + '"});', run).a, "xy");
    assertEq(assertReportedOnce("({'a':'" + T + "'})", run).a, "xy");
    assertReportedOnce('({"a":"' + T + '",,})', code => {
      assertThrowsInstanceOf(() => run(code), SyntaxError);
    });
  }
}

function jsonValueKeepsTheEvalStep() {
  const value = assertReportedOnce('["' + T + '"]', directEval)[0];
  assertFullTainted(value);
  assertHasTaintOperation(value, "eval");
}

function untaintedJSONIsNotReported() {
  captured.length = 0;
  assertEq(directEval('({"a":"xy"})').a, "xy");
  assertEq(indirectEval('["xy"]')[0], "xy");
  assertEq(captured.length, 0);
}

runTaintTest(jsonIsReportedOnce);
runTaintTest(otherCodeIsReportedOnce);
runTaintTest(jsonValueKeepsTheEvalStep);
runTaintTest(untaintedJSONIsNotReported);

// A report or a JSON parse that runs out of memory leaves no stray exception.
if (typeof oomTest === "function") {
  oomTest(() => directEval('({"a":"' + T + '"})'));
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
