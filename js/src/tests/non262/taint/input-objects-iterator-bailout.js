/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

function scanIteratorParts(parts) {
  const enteredIon = inIon() === true;
  let length = 0;
  for (const part of parts) {
    length += part.length;
  }
  return {enteredIon, exitedIon: inIon() === true, length};
}

function testMarkedIteratorResultBailout() {
  const options = getJitCompilerOptions();
  const clean = ["a", "b"];
  let reachedIon = false;
  for (let index = 0; index < 5000; index++) {
    const sample = scanIteratorParts(clean);
    assertEq(sample.length, 2);
    if (sample.enteredIon) {
      reachedIon = true;
      break;
    }
  }
  if (options["ion.enable"]) {
    assertEq(reachedIon, true);
  }

  const tainted = [String.tainted("a", "location.search"),
                   String.tainted("b", "location.search")];
  let bailedFromIon = false;
  setInputRecording(true);
  try {
    for (let index = 0; index < 20; index++) {
      const sample = scanIteratorParts(tainted);
      assertEq(sample.length, 2);
      bailedFromIon ||= sample.enteredIon && !sample.exitedIon;
    }
    const records = drainInputRecords().filter(record =>
      record.kind === "property" &&
      (record.key === "done" || record.key === "value"));
    const hasRecord = (tier, key) => records.some(record =>
      record.key === key && (tier === "ion"
        ? record.tier === "ion" : record.tier !== "ion"));
    const ionDone = hasRecord("ion", "done");
    const ionValue = hasRecord("ion", "value");
    const otherDone = hasRecord("other", "done");
    const otherValue = hasRecord("other", "value");
    assertEq(ionDone, ionValue);
    assertEq(otherDone, otherValue);
    if (reachedIon) {
      assertEq(ionDone || (bailedFromIon && otherDone), true);
    } else {
      assertEq(otherDone, true);
    }
  } finally {
    setInputRecording(false);
  }
}

if (typeof setInputObjectsEnabled === "function") {
  setInputObjectsEnabled(true);
  try {
    testMarkedIteratorResultBailout();
  } finally {
    setInputObjectsEnabled(false);
  }
}

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
