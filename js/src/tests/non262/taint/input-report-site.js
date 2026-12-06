/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// An input read through a DOM getter or method that is neither movable nor
// eliminatable reports in every tier, and every tier reports the same site:
// the same line, column, script and pc offset. FakeDOMObject's inputRead and
// doFoo record through JS::ReportInputRecord. Run this under every tier
// configuration: jstests.py --jitflags=all non262/taint

var WARMUP = 3000;

function readGetter(o) { return o.inputRead; }
function readMethod(o, key) { return o.doFoo(key); }
function wrapGetter(o) { return readGetter(o); }
function wrapMethod(o, key) { return readMethod(o, key); }
function readAfterCall(o) { return String(1) + o.inputRead; }
function wrapAfterCall(o) { return readAfterCall(o); }
function readInAssignment(o) { o.doFoo(String(2)).x = o.inputRead; }
function wrapInAssignment(o) { return readInAssignment(o); }
function readPlainAssignment(o) { var el = {}; el.y = o.inputRead; }
function wrapPlainAssignment(o) { return readPlainAssignment(o); }
function readAsArgument(o) { return String(o.inputRead); }
function wrapAsArgument(o) { return readAsArgument(o); }
function readAfterOperator(o) { return 1 + o.inputRead; }
function wrapAfterOperator(o) { return readAfterOperator(o); }
function readNameAssignment(o) { let v; v = o.inputRead; return v; }
function wrapNameAssignment(o) { return readNameAssignment(o); }

function siteOf(r) {
  return [r.filename, r.line, r.column, r.sourceId, r.sourceStart,
          r.pcOffset].join(":");
}

function recordsByRead(records) {
  var byRead = new Map();
  for (var r of records) {
    var read = r.operation + ":" + r.key;
    if (!byRead.has(read))
      byRead.set(read, []);
    byRead.get(read).push(r);
  }
  return byRead;
}

function siteParityTest() {
  var o = new FakeDOMObject();
  setInputRecording(true);
  for (var i = 0; i < WARMUP; i++) {
    wrapGetter(o);
    wrapMethod(o, "ab");
    wrapMethod(o, "abc");
  }
  var records = drainInputRecords();
  setInputRecording(false);

  assertEq(records.length, 3 * WARMUP);
  var byRead = recordsByRead(records);
  assertEq(byRead.size, 3);
  var tiers = new Set();
  for (var [read, rs] of byRead) {
    var sites = new Set(rs.map(siteOf));
    assertEq(sites.size, 1, read + " reported " + [...sites].join(" and "));
    for (var r of rs)
      tiers.add(r.tier);
  }
  assertEq(byRead.get("doFoo:ab").every(r => r.present), true);
  assertEq(byRead.get("doFoo:abc").every(r => !r.present), true);
  assertEq(byRead.get("inputRead:null").every(r => r.key === null), true);

  var options = getJitCompilerOptions();
  if (options["ion.enable"] && options["ion.warmup.trigger"] < WARMUP / 2)
    assertEq(tiers.has("ion"), true, "no record from Ion: " + [...tiers]);
  if (options["baseline.enable"] &&
      options["baseline.warmup.trigger"] < WARMUP / 2 &&
      !(options["ion.enable"] && options["ion.warmup.trigger"] <= 1))
    assertEq(tiers.has("baseline"), true, "no record from Baseline: " + [...tiers]);
}

// A getter's column comes from the line table, the same in every tier. After a
// call or an operator, or as an argument, it has its own column, the start of
// its member expression. On the right of an assignment it has no column entry
// of its own and takes the last one before it: the call in the target, or,
// without a call, the start of the statement.
function getterColumnTest() {
  var o = new FakeDOMObject();
  var shapes = [
    [wrapAfterCall, readAfterCall, "o.inputRead"],
    [wrapAfterOperator, readAfterOperator, "o.inputRead"],
    [wrapAsArgument, readAsArgument, "o.inputRead"],
    [wrapInAssignment, readInAssignment, "doFoo"],
    [wrapPlainAssignment, readPlainAssignment, "el.y"],
    [wrapNameAssignment, readNameAssignment, "v = "],
  ];
  for (var [wrap, read, columnOf] of shapes) {
    setInputRecording(true);
    for (var i = 0; i < WARMUP; i++)
      wrap(o);
    var records = drainInputRecords().filter(r => r.operation === "inputRead");
    setInputRecording(false);

    assertEq(records.length, WARMUP);
    var sites = new Set(records.map(siteOf));
    assertEq(sites.size, 1, read.name + " reported " + [...sites].join(" and "));
    // The function declarations start at column 1 of their lines.
    assertEq(records[0].column, read.toString().indexOf(columnOf) + 1,
             read.name + ": column");
  }
}

// Code the debugger runs, and any eval or Function below it, is flagged so
// that Gecko drops its reads. Page code that it calls is not.
function debuggerTest() {
  var g = newGlobal({newCompartment: true});
  var dbg = new Debugger();
  var gw = dbg.addDebuggee(g);
  g.eval("var o = new FakeDOMObject(); function pageRead() { return o.inputRead; }");
  var cases = [
    ["o.inputRead", true],
    ["eval('o.inputRead')", true],
    ["eval('eval(\\'o.inputRead\\')')", true],
    ["Function('return o.inputRead')()", true],
    ["pageRead()", false],
  ];
  for (var [code, flagged] of cases) {
    setInputRecording(true);
    gw.executeInGlobal(code);
    var records = drainInputRecords().filter(r => r.operation === "inputRead");
    setInputRecording(false);
    assertEq(records.length, 1, code);
    assertEq(records[0].debugger, flagged, code);
  }
  setInputRecording(true);
  g.eval("eval('o.inputRead')");
  var pageEval = drainInputRecords().filter(r => r.operation === "inputRead");
  setInputRecording(false);
  assertEq(pageEval.length, 1);
  assertEq(pageEval[0].debugger, false);
}

// Nothing is recorded while recording is off.
function offTest() {
  var o = new FakeDOMObject();
  for (var i = 0; i < 10; i++)
    wrapMethod(o, "ab");
  setInputRecording(true);
  assertEq(drainInputRecords().length, 0);
  setInputRecording(false);
}

if (typeof setInputRecording === "function") {
  siteParityTest();
  getterColumnTest();
  debuggerTest();
  offTest();
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
