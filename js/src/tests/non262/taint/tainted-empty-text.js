// |reftest| skip-if(!xulRuntime.shell) -- needs evaluate
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// String.tainted of an empty text gives the empty text. It must not end the
// script, as an error that nobody can catch does.

const after = code => evaluate(`${code}; "after"`, {catchTermination: true});

assertEq(after("String.tainted('')"), "after");
assertEq(String.tainted("").length, 0);

// Nor may a write of something else than ranges to |taint|, which changes
// nothing.
for (const value of ["5", "null", "undefined", "'x'", "{}", "[5]", "[{}]", "[{flow: 5}]", "[{flow: []}]",
                     "[{flow: [5]}]", "[{flow: [{operation: 'x'}, {}]}]"]) {
  assertEq(after(`String.tainted("a").taint = ${value}`), "after", value);
}
const text = String.tainted("abc");
text.taint = [{begin: 0, end: 1, flow: [{}]}];
assertEq(text.taint[0].end, 3);
text.taint = [{begin: 0, end: 1, flow: [{operation: "x"}]}];
assertEq(text.taint[0].end, 1);
text.taint = [];
assertEq(text.taint.length, 0);

if (typeof reportCompare === "function")
  reportCompare(true, true);
