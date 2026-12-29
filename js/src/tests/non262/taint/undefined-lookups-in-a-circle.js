// |reftest| skip-if(!xulRuntime.shell) -- needs setNameLookupsEnabled
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// With a proxy in it, a chain of prototypes can be a circle. A loop over the names
// of such an object has no end, but it can be interrupted, also while its lookups
// are recorded.

setNameLookupsEnabled(true, true);
setInputRecording(true);

const circle = {};
Object.setPrototypeOf(circle, new Proxy(circle, {}));
for (const ask of [() => circle.name, () => "name" in circle]) {
  let error;
  try {
    ask();
  } catch (e) {
    error = e;
  }
  assertEq(error instanceof InternalError, true, "too much recursion");
}
assertEq(drainInputRecords().length, 0);

setInterruptCallback(() => false);
assertEq(evaluate("interruptIf(true); for (const name in circle) {}", {catchTermination: true}), "terminated");

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
// The interrupt has set another exit code.
quit(0);
