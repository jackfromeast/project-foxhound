// |reftest| skip-if(!xulRuntime.shell) -- the browser sends an event, see taint/test/mochitest/test_taint_report_event.html
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The shell hands each taint report to dispatchEvent of the global. Other tests
// here rely on it, and most of them would not notice if none came any more.

void String.prototype;
const flow = () => { foxhound_sink("a" + String.tainted("b", "location.search"), "innerHTML"); };

// Without a target a flow goes on.
flow();

const reports = [];
globalThis.dispatchEvent = ({info}) => { reports.push(info); };

(function writer() { flow(); })();
assertEq(reports.length, 1);
const [{str, sink, stack, timestamp}] = reports;
assertEq(str, "ab");
assertEq(str.taint[0].begin, 1);
assertEq(str.taint[0].flow.at(-1).operation, "location.search");
assertEq(str.taint[0].flow.some(({operation}) => operation === "innerHTML"), true);
assertEq(sink, "innerHTML");
assertEq(/writer@/.test(stack), true);
assertEq(typeof timestamp, "number");

foxhound_sink("no taint", "innerHTML");
assertEq(reports.length, 1);

// A flow of the target itself is reported, but the third one in a row only
// warned of. An error of the target stays there.
enableLastWarning();
for (let i = 0; i < 100; i++) {
  reports.length = 0;
  clearLastWarning();
  globalThis.dispatchEvent = ({info}) => {
    reports.push(info);
    flow();
    throw new Error("of the target");
  };
  flow();
  assertEq(reports.length, 2);
  assertEq(getLastWarning().message.startsWith(
    "Tainted flow from location.search into innerHTML! It sent no report"), true);
}
clearLastWarning();
globalThis.dispatchEvent = ({info}) => { reports.push(info); };
flow();
assertEq(getLastWarning().message, "Tainted flow from location.search into innerHTML!");
disableLastWarning();

// The report goes to the global of the sink.
const other = newGlobal({newCompartment: true});
other.eval(`void String.prototype; var reports = 0; globalThis.dispatchEvent = () => { reports++; };`);
other.eval(`foxhound_sink(String.tainted("x"), "innerHTML")`);
assertEq(other.reports, 1);
assertEq(reports.length, 3);

// A worker has its own.
if (helperThreadCount() > 0) {
  const cell = new Int32Array(new SharedArrayBuffer(4));
  setSharedObject(cell.buffer);
  evalInWorker(`
    void String.prototype;
    let reports = 0;
    globalThis.dispatchEvent = () => { reports++; };
    foxhound_sink(String.tainted("x"), "innerHTML");
    const cell = new Int32Array(getSharedObject());
    Atomics.store(cell, 0, 1 + reports);
    Atomics.notify(cell, 0);`);
  Atomics.wait(cell, 0, 0, 10000);
  assertEq(cell[0], 2);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
