/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Foxhound: a sink string whose Foxtrot canary token carries no attacker
// source is reported with a "canary" source operation on the token. The
// shell has no window, so the report function's targets are stubbed.

const TOKEN = "fxk2c9q4m7w1z8a3b6d0e5g2h4j7n9p1";

// String's lazy initialization defines foxhound_sink on a new global.
const STUBS = `
  void String.prototype;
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
`;

eval(STUBS);
setTaintCanaryFallback(true);

function canaryOps(info) {
  const ops = [];
  for (const range of info.str.taint) {
    for (const op of range.flow) {
      if (op.operation === "canary") {
        ops.push({begin: range.begin, end: range.end, args: op.arguments});
      }
    }
  }
  return ops;
}

function reportOf(str, sink = "innerHTML") {
  captured.length = 0;
  foxhound_sink(str, sink);
  assertEq(captured.length <= 1, true, "at most one report");
  return captured[0];
}

function untaintedToken() {
  const info = reportOf("<b>" + TOKEN + "'\"<x></b>");
  assertEq(info.sink, "innerHTML");
  const ops = canaryOps(info);
  assertEq(ops.length, 1);
  assertEq(ops[0].begin, 3);
  assertEq(ops[0].end, 35);
  assertEq(ops[0].args[0], TOKEN);
  assertEq(ops[0].args[1], "untainted");
}

function attackerToken() {
  const info = reportOf(String.tainted(TOKEN + "<b>", "location.search"));
  assertEq(canaryOps(info).length, 0);
}

function nonAttackerToken() {
  const info = reportOf(String.tainted("<b>" + TOKEN, "fetch.json()"));
  const ops = canaryOps(info);
  assertEq(ops.length, 1);
  assertEq(ops[0].args[1], "no attacker source");
  assertEq(ops[0].begin, 3);
}

function untaintedTokenInTaintedString() {
  const info = reportOf(String.tainted("abc", "location.search") + TOKEN);
  const ops = canaryOps(info);
  assertEq(ops.length, 1);
  assertEq(ops[0].begin, 3);
  assertEq(ops[0].args[1], "untainted");
}

function pageStringStaysUntainted() {
  const s = "<b>" + TOKEN + "</b>";
  const info = reportOf(s);
  assertEq(canaryOps(info).length, 1);
  assertEq(s.taint.length, 0);
}

function noTokenNoReport() {
  assertEq(reportOf("<b>" + TOKEN.slice(0, 31) + "</b>"), undefined);
  assertEq(reportOf("<b>" + TOKEN.toUpperCase() + "</b>"), undefined);
}

function ropeArgument() {
  const rope = typeof newRope === "function" ?
    newRope("a".repeat(40), TOKEN) : "a".repeat(40) + TOKEN;
  const info = reportOf(rope);
  assertEq(canaryOps(info)[0].begin, 40);
}

function evalKeepsItsStep() {
  captured.length = 0;
  const code = String.tainted(`/*${TOKEN}*/ var fxEvalLiteral = 'a';`, "fetch.json()");
  eval(code);
  assertEq(captured.length, 1);
  assertEq(canaryOps(captured[0]).length, 1);
  const steps = fxEvalLiteral.taint[0].flow.map(op => op.operation);
  assertEq(steps.includes("eval"), true, "the eval'd string keeps the eval step");
}

function fallbackOff() {
  setTaintCanaryFallback(false);
  assertEq(reportOf("<b>" + TOKEN + "</b>"), undefined);
  setTaintCanaryFallback(true);
}

function debuggerCallerIsSkipped() {
  const g = newGlobal({newCompartment: true});
  g.eval(STUBS);
  g.TOKEN = TOKEN;
  const dbg = new Debugger();
  const gw = dbg.addDebuggee(g);
  gw.executeInGlobal(`foxhound_sink("<b>" + TOKEN, "innerHTML")`);
  assertEq(g.captured.length, 0, "debugger code reports no canary");
  g.eval(`foxhound_sink("<b>" + TOKEN, "innerHTML")`);
  assertEq(g.captured.length, 1, "page code does");
  dbg.removeAllDebuggees();
}

function privilegedCallerIsSkipped() {
  const g = newGlobal({newCompartment: true, systemPrincipal: true});
  g.eval(STUBS);
  g.TOKEN = TOKEN;
  g.eval(`foxhound_sink("<b>" + TOKEN, "innerHTML")`);
  assertEq(g.captured.length, 0);
}

function workerIsSkipped() {
  if (typeof evalInWorker !== "function" || typeof setSharedObject !== "function") {
    return;
  }
  const sab = new SharedArrayBuffer(4);
  setSharedObject(sab);
  evalInWorker(`
    ${STUBS}
    setTaintCanaryFallback(true);
    foxhound_sink("<b>${TOKEN}", "innerHTML");
    const cell = new Int32Array(getSharedObject());
    Atomics.store(cell, 0, captured.length + 1);
    Atomics.notify(cell, 0);
  `);
  const cell = new Int32Array(sab);
  Atomics.wait(cell, 0, 0, 10000);
  assertEq(Atomics.load(cell, 0), 1, "a worker reports no canary");
}

// A report that runs out of memory is dropped and never throws into the page.
function oomIsDropped() {
  if (typeof oomTest !== "function") {
    return;
  }
  oomTest(() => eval(String.tainted("1+1", "location.search")));
  oomTest(() => Function(String.tainted("return 1", "location.search")));
  oomTest(() => foxhound_sink("<b>" + TOKEN, "innerHTML"));
}

runTaintTest(untaintedToken);
runTaintTest(attackerToken);
runTaintTest(nonAttackerToken);
runTaintTest(untaintedTokenInTaintedString);
runTaintTest(pageStringStaysUntainted);
runTaintTest(noTokenNoReport);
runTaintTest(ropeArgument);
runTaintTest(evalKeepsItsStep);
runTaintTest(fallbackOff);
runTaintTest(debuggerCallerIsSkipped);
runTaintTest(privilegedCallerIsSkipped);
runTaintTest(workerIsSkipped);
runTaintTest(oomIsDropped);

if (typeof reportCompare === "function")
  reportCompare(true, true);
