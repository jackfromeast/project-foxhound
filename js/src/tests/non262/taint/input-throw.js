// |reftest| skip-if(!xulRuntime.shell) -- needs setInputRecording
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A builtin that throws on a tainted text makes one record of kind "throw"
// with the text and the error, whether or not the page catches the error.

function attacker(value) {
  return String.tainted(value, "MessageEvent");
}

// Runs |fn| and returns what it threw and the throw records it made.
function run(fn, ...args) {
  let error = null;
  setInputRecording(true);
  try {
    fn(...args);
  } catch (e) {
    error = e;
  }
  const records = drainInputRecords().filter(r => r.kind === "throw");
  setInputRecording(false);
  return {error, records};
}

function assertRecord(record, operation, text, error) {
  assertEq(record.source, "string", operation);
  assertEq(record.operation, operation);
  assertEq(record.key, null, operation);
  assertEq(record.present, true, operation);
  assertEq(record.value, text.slice(0, 128), operation);
  assertEq(record.error, String(error), operation);
  assertEq(record.taintSources.join(), "MessageEvent", operation);
}

const CASES = [
  ["JSON.parse", text => JSON.parse(text), "{x", SyntaxError],
  ["JSON.parse", text => JSON.parse(text, (key, value) => value), "[1,",
   SyntaxError],
  ["JSON.parse", text => JSON.parse(text), "\u6f22\u5b57", SyntaxError],
  ["JSON.parse", text => JSON.parse(text), "x".repeat(300), SyntaxError],
  ["decodeURIComponent", text => decodeURIComponent(text), "100%", URIError],
  ["decodeURI", text => decodeURI(text), "%E0%A4%A", URIError],
  ["RegExp", text => new RegExp(text), "(", SyntaxError],
  ["RegExp", text => RegExp(text, "g"), "[z-a]", SyntaxError],
  ["RegExp", text => "abc".match(text), "*", SyntaxError],
  ["RegExp", text => /a/.compile(text), "(?<", SyntaxError],
];

function throwsOnTaintedText() {
  for (const [operation, fn, text, type] of CASES) {
    const plain = run(fn, text);
    assertEq(plain.error instanceof type, true, operation);
    assertEq(plain.records.length, 0, operation + " without taint");

    const tainted = run(fn, attacker(text));
    assertEq(tainted.error instanceof type, true, operation);
    assertEq(tainted.error.message, plain.error.message, operation);
    assertEq(tainted.records.length, 1, operation);
    assertRecord(tainted.records[0], operation, text, tainted.error);
  }
}

function caughtByThePage() {
  let fallback = null;
  const parse = text => {
    try {
      return JSON.parse(text);
    } catch {
      fallback = text;
      return null;
    }
  };
  const {error, records} = run(parse, attacker("no JSON"));
  assertEq(error, null);
  assertEq(fallback, "no JSON");
  assertEq(records.length, 1);
}

function placeOfTheCall() {
  const parse = text => { let v; v = JSON.parse(text); return v; };
  const {error, records} = run(parse, attacker("}"));
  assertEq(records[0].line, error.lineNumber);
  assertEq(records[0].column, error.columnNumber);
  const mapped = run(texts => texts.map(JSON.parse), [attacker("}")]);
  assertEq(mapped.records.length, 1);
  assertEq(mapped.records[0].line, error.lineNumber + 4);
}

function partOfTheTextIsEnough() {
  const {records} = run(JSON.parse, '{"a":' + attacker("b") + "}");
  assertEq(records.length, 1);
  assertEq(records[0].value, '{"a":b}');
  const other = run(JSON.parse, String.tainted("b", "fetch.text()"));
  assertEq(other.records.length, 1);
  assertEq(other.records[0].taintSources.length, 0);
}

function noRecordWithoutAnErrorOfTheBuiltin() {
  assertEq(run(JSON.parse, attacker('{"a":1}')).records.length, 0);
  assertEq(run(decodeURIComponent, attacker("%41")).records.length, 0);
  assertEq(run(text => new RegExp(text), attacker("a+")).records.length, 0);
  assertEq(run(text => new RegExp("a", text), attacker("no")).records.length,
           0);

  const own = run(JSON.parse, attacker("[1]"), () => {
    throw new SyntaxError("of the page");
  });
  assertEq(own.error.message, "of the page");
  assertEq(own.records.length, 0);

  const nested = run(JSON.parse, attacker('["x"]'), (key, value) =>
    (typeof value === "string" ? JSON.parse(value) : value));
  assertEq(nested.error instanceof SyntaxError, true);
  assertEq(nested.records.length, 1);
  assertEq(nested.records[0].value, "x");
}

runTaintTest(throwsOnTaintedText);
runTaintTest(caughtByThePage);
runTaintTest(placeOfTheCall);
runTaintTest(partOfTheTextIsEnough);
runTaintTest(noRecordWithoutAnErrorOfTheBuiltin);

if (typeof reportCompare === "function")
  reportCompare(true, true);
