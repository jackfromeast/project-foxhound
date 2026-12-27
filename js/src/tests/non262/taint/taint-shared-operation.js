// |reftest| skip-if(!xulRuntime.shell) -- needs countTaintNodes
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// An operation adds a node to each range of a text, and all of these nodes
// share one copy of the operation with its operands and its place.

const PIECES = 1000;
const input = text => String.tainted(text, "location.search");
const text = Array.from({length: PIECES}, () => input("a")).join("-");
assertEq(text.taint.length, PIECES);

// The texts come in an object, since a call adds a node to a text it is given.
function assertAdded({after}, nodes, operations, what) {
  const before = countTaintNodes(text);
  const counts = countTaintNodes(after);
  assertEq(counts.nodes - before.nodes, nodes, what + ": nodes");
  assertEq(counts.operations - before.operations, operations,
           what + ": operations");
}

assertAdded({after: text.toUpperCase()}, PIECES, 1, "a method");
assertAdded({after: encodeURIComponent(text)}, PIECES, 1, "an encoder");
assertAdded({after: text + "b"}, PIECES, 1, "a join with a plain text");

// The nodes of a join say from which side their range came.
const both = text + text;
assertAdded({after: both}, 2 * PIECES, 2, "a join of two texts");
const sideOf = range => range.flow[0].arguments.at(-1);
assertEq([both.taint.at(0), both.taint.at(-1)].map(sideOf).join(),
         "tainted:LR:L,tainted:LR:R");

if (typeof reportCompare === "function")
  reportCompare(true, true);
