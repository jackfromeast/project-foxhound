// |reftest| fails -- addTaintToArray in String.js reads the length and the elements of any result
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// match and split return what a page's Symbol.match and Symbol.split give,
// without a look at it. There is no taint in this test.

const reads = [];
const result = new Proxy(["x"], {
  get(target, key) { reads.push(String(key)); return target[key]; },
});

assertEq("abc".match({[Symbol.match]: () => result}), result);
assertEq("abc".split({[Symbol.split]: () => result}), result);
assertEq(reads.join(), "");

if (typeof reportCompare === "function")
  reportCompare(true, true);
