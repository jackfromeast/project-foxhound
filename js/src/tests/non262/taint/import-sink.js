// |reftest| skip-if(!xulRuntime.shell) -- needs drainJobQueue
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Foxhound: a dynamic import goes on whether or not its sink sends a report.

var captured = [];

function importedValue(value) {
  captured.length = 0;
  let result;
  import("javascript: export default '" + value + "';")
      .then(module => { result = module.default; }, error => { result = error; });
  drainJobQueue();
  return result;
}

function importsWithoutReport(value) {
  assertEq(importedValue(value), String(value));
  assertEq(captured.length, 0);
}

// Without a window, no report has a target.
function reportWithoutTarget() {
  importsWithoutReport(String.tainted("no window", "location.search"));
}

function untaintedSpecifier() {
  importsWithoutReport("untainted");
}

function compareOnlySpecifier() {
  importsWithoutReport(String.tainted("https://a.example", "MessageEvent.origin"));
}

function taintedSpecifier() {
  assertEq(importedValue(String.tainted("tainted", "location.search")), "tainted");
  assertEq(captured.length, 1);
  assertEq(captured[0].sink, "import()");
  assertEq(captured[0].str, "javascript: export default 'tainted';");
}

runTaintTest(reportWithoutTarget);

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

runTaintTest(untaintedSpecifier);
runTaintTest(compareOnlySpecifier);
runTaintTest(taintedSpecifier);

// A page that breaks the report breaks no import.
globalThis.dispatchEvent = () => { throw new Error("from the page"); };
importsWithoutReport(String.tainted("throws", "location.search"));

if (typeof reportCompare === "function")
  reportCompare(true, true);
