// |reftest| skip-if(!xulRuntime.shell)
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Foxhound: a comparison with a window is recorded once code of the realm has
// read the source of a message, which pops a fuse. The shell has no windows, but
// the engine takes any wrapper for one and leaves it to the embedder to look.
// Before that, and for all other objects, nothing is recorded, and every
// comparison gives the same as without records. Run this under every tier
// configuration: jstests.py --jitflags=all non262/taint

const WARMUP = 3000;

const other = newGlobal({newCompartment: true});
const wrapped = other.eval("({})");
const [plain, again] = [{}, {}];
const scripted = new Proxy(plain, {});

const COMPARISONS = {
  StrictEq: (a, b) => a === b,
  StrictNe: (a, b) => a !== b,
  Eq: (a, b) => a == b,
  Ne: (a, b) => a != b,
};

const PAIRS = [
  [plain, plain, true], [plain, again, false], [plain, scripted, false], [scripted, scripted, true],
  [wrapped, wrapped, true], [wrapped, plain, false], [scripted, wrapped, false],
  [plain, null, false], [wrapped, undefined, false], [plain, "text", false], [wrapped, 1, false],
];

function recordsOf(compare, a, b, expected) {
  setInputRecording(true);
  for (let i = 0; i < WARMUP; i++) {
    if (compare(a, b) !== expected) {
      throw new Error(`round ${i}: not ${expected}`);
    }
  }
  const records = drainInputRecords();
  setInputRecording(false);
  return records;
}

// Each comparison sees all pairs in turn, so one place has stubs for all.
function checkAll(isRecorded) {
  for (const [operation, compare] of Object.entries(COMPARISONS)) {
    for (const [a, b, equal] of PAIRS) {
      const records = recordsOf(compare, a, b, operation.endsWith("Ne") ? !equal : equal);
      const hasWindow = isRecorded && Object(a) === a && Object(b) === b && [a, b].includes(wrapped);
      assertEq(records.length, hasWindow ? WARMUP : 0, operation);
      for (const record of records) {
        assertEq(`${record.kind} ${record.source} ${record.operation} ${record.present}`,
                 `compare window ${operation} ${equal}`);
      }
    }
  }
}

setInputComparisonsEnabled(true);
checkAll(false);
popAllFusesInRealm();
checkAll(true);
setInputComparisonsEnabled(false);
checkAll(false);

if (typeof reportCompare === "function")
  reportCompare(true, true);
