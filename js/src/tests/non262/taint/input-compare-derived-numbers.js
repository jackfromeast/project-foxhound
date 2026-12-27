// |reftest| skip-if(!xulRuntime.shell) fails -- a number that is made of an input carries no taint, so its comparisons make no record
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A page that turns an input into a number and compares that tells what it
// accepts, as one that compares the text does.

const input = String.tainted("7", "location.search");
const COMPARISONS = {
  charCodeAt: () => input.charCodeAt(0) === 47,
  parseInt: () => parseInt(input) === 12,
  Number: () => Number(input) === 12,
  length: () => input.length === 32,
};

function hasRecord(compare) {
  setInputRecording(true);
  compare();
  const records = drainInputRecords().filter(r => r.kind === "compare");
  setInputRecording(false);
  return records.length === 1;
}

setInputComparisonsEnabled(true);
const silent = Object.keys(COMPARISONS).filter(name => !hasRecord(COMPARISONS[name]));
setInputComparisonsEnabled(false);
assertEq(silent.join(), "");

if (typeof reportCompare === "function")
  reportCompare(true, true);
