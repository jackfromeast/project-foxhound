/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A table switch records its string discriminant through a VM call, at a
// resume point at the switch itself. GCs that discard JIT code while the
// recorder allocates its keys must leave every run in the right case. Run
// this under every tier configuration, and with a debug shell for gczeal:
// jstests.py --jitflags=all non262/taint

const RUNS = 1500;

function route(k) {
  switch (k) {
    case 1000: return "a";
    case 1001: return "b";
    case 1002: return "c";
    case 1004: return "e";
    default: return "default";
  }
}

if (typeof setInputComparisonsEnabled === "function") {
  const id = String.tainted("fx1001", "location.search");
  setInputComparisonsEnabled(true);
  setInputRecording(true);
  let records;
  try {
    if (typeof gczeal === "function") {
      // Compacting GCs discard JIT code.
      gczeal(14, 5);
    }
    for (let i = 0; i < RUNS; i++) {
      assertEq(route(id), "default", "string discriminant");
      assertEq(route(1001), "b", "number discriminant");
      assertEq(route(1000 + (i % 5)), ["a", "b", "c", "default", "e"][i % 5],
               "case " + (1000 + (i % 5)));
    }
  } finally {
    if (typeof gczeal === "function") {
      gczeal(0);
    }
    records = drainInputRecords().filter(r => r.kind === "compare");
    setInputRecording(false);
    setInputComparisonsEnabled(false);
  }
  // A bailout in the recorder runs the switch again, so a run can record
  // twice.
  for (const key of ["1000", "1001", "1002", "1004"]) {
    const found = records.filter(r => r.key === key);
    assertEq(found.length >= RUNS, true, key + ": " + found.length);
    assertEq(found.every(r => r.needle_type === "number" && !r.present), true,
             key + " fields");
  }
  assertEq(records.filter(r => r.key === "1003").length, 0,
           "no needle for a hole");
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
