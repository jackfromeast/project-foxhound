// |reftest| fails -- all literals with the same characters are one entry in the table of the parser (ParserAtomsTable::internChar16)
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Each literal has the taint of its own characters in the code, whatever other
// literals and names there are.

const marks = (...words) => (0, eval)(`["${words.join('", "')}"].concat()`).map(text => text.taint.length).join();

assertEq(marks("homepage", "homepage"), "0,0");
assertEq(marks(String.tainted("homepage"), "homepage"), "1,0");
assertEq(marks("homepage", String.tainted("homepage")), "0,1");
assertEq((0, eval)(`({homepage: 1, value: "${String.tainted("homepage")}"})`).value.taint.length, 1);

if (typeof reportCompare === "function")
  reportCompare(true, true);
