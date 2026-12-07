/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// oomTest fails each allocation of a function in turn. Foxhound's hooks must
// then fail the operation with the out-of-memory error, or finish without
// leaving it pending, and never crash: the registration of nursery strings,
// the taint marking of a call's arguments, the taint arguments of an
// operation, and the strings that carry taint out of an operation.
// oomTest exists in debug and fuzzing shells only, the toString test runs in
// every shell.

function callee(s) {
  return s.length;
}

function oomTests() {
  const tainted = String.tainted("Hello World", "location.search");
  const long = String.tainted("x".repeat(300), "location.search");
  const manyArgs = new Array(300).fill(tainted);
  const rope = String.tainted("abc", "location.search") +
               String.tainted("DEF", "location.hash");
  const cases = [
    () => ({a: 1}).a,
    () => "plain".toUpperCase(),
    () => callee(tainted),
    () => Reflect.apply(callee, null, [tainted]),
    () => Reflect.apply(callee, null, [rope]),
    () => tainted.toUpperCase(),
    () => tainted.repeat(3),
    () => [tainted, tainted].join(","),
    () => tainted.charAt(1),
    () => unescape(escape(tainted)),
    () => encodeURIComponent(tainted),
    () => tainted.match(/(o)/),
    () => JSON.stringify({name: tainted}),
    () => String.tainted("q", "location.search"),
    () => String.tainted("q", "location.search", 12345.25, 1.5),
    () => long.charAt(299),
    () => long.at(299),
    () => long.split(""),
    () => Reflect.apply(callee, null, manyArgs),
  ];
  for (const c of cases) {
    oomTest(c);
  }
}

// A taint operation converts its arguments only to record them, so a page's
// toString that the operation itself never calls must not throw.
function pageToStringTest() {
  const tainted = String.tainted("abcdef", "location.search");
  const start = {
    valueOf() { return 1; },
    toString() { throw new Error("toString of a taint argument"); },
  };
  assertEq(tainted.substring(start), "bcdef");
  assertEq(tainted.slice(start), "bcdef");
}

pageToStringTest();

if (typeof oomTest === "function") {
  oomTests();
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
