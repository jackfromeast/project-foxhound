// |reftest| skip-if(!xulRuntime.shell) fails -- an object that outlived a small collection keeps its room among the marked ones until a full one, also when the page has dropped it (sweepAfterMinorGC in InputObject.cpp)
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A page shows one list of rows after the other and drops the last one. It never
// holds more than 2,000 rows, so all of them have room for a mark.
// input-objects-mark-limits.js has the other half: rows that are dropped before
// a collection give their room back at the next one.

const PAGES = 10;
const ROWS = 1000;
const input = String.tainted("x", "location.search");

const withoutMark = [];
setInputObjectsEnabled(true);
gc();
let rows;
for (let page = 0; page < PAGES; page++) {
  rows = Array.from({length: ROWS}, (_, id) => ({id, text: input}));
  minorgc();
  withoutMark.push(rows.filter(row => !isInputObject(row)).length);
}
setInputObjectsEnabled(false);
assertEq(withoutMark.join(), Array(PAGES).fill(0).join());

if (typeof reportCompare === "function")
  reportCompare(true, true);
