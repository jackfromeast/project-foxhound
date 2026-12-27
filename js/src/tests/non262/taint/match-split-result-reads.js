/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// match and split return what a page's Symbol.match and Symbol.split give,
// without a look at it.

const reads = [];
const result = new Proxy(["x"], {
  get(target, key) { reads.push(String(key)); return target[key]; },
});

assertEq("abc".match({[Symbol.match]: () => result}), result);
assertEq("abc".split({[Symbol.split]: () => result}), result);
const tainted = String.tainted("abc");
assertEq(tainted.match({[Symbol.match]: () => result}), result);
assertEq(tainted.split({[Symbol.split]: () => result}), result);
assertEq(reads.join(), "");

// The strings of the page's own array get no step, and nothing in it is called.
const array = [tainted, 1, , {toString() { reads.push("toString"); return ""; }}, "x"];
Object.defineProperty(array, 5, {get() { reads.push("5"); return "x"; }});
assertEq("abc".match({[Symbol.match]: () => array}), array);
assertEq(reads.join(), "");
assertEq(tainted.taint[0].flow.some(({operation}) => operation === "match"), false);
assertEq(tainted.match(/b/)[0].taint[0].flow[0].operation, "match");

if (typeof reportCompare === "function")
  reportCompare(true, true);
