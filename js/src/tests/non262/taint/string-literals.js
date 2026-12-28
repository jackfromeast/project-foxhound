/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Foxhound: string literals compiled from tainted script text keep the taint,
// including non-ASCII characters and escapes, also when an identifier has the
// same characters. A literal inside a lazily compiled function keeps it only
// when an attacker can fill it (literals-of-later-functions.js).

var fxLiteral;
var fxRead;

function literalOf(body) {
  fxLiteral = undefined;
  eval(taint("fxLiteral = " + body + ";"));
  return fxLiteral;
}

function literalsKeepTaint() {
  for (let [body, expected] of [
    ['"plain"', "plain"],
    ['"a€b"', "a€b"],
    ['"a😀b"', "a😀b"],
    ['"a\\éb"', "aéb"],
    ['"a\\"b"', 'a"b'],
    ['"a\\x41b"', "aAb"],
    ['"a\\u0041b"', "aAb"],
    ['"a\\u{1F600}b"', "a😀b"],
    ['"a\\\nb"', "ab"],
    ["`a€b`", "a€b"],
  ]) {
    let value = literalOf(body);
    assertEq(value, expected, body);
    assertFullTainted(value);
  }
}

function identifierWithTheSameText() {
  globalThis.fxid1x = d => {
    fxRead = d.q;
  };
  fxRead = undefined;
  eval(taint('fxid1x({"q":"other1"})'));
  assertFullTainted(fxRead);
  fxRead = undefined;
  eval(taint('fxid1x({"q":"fxid1x"})'));
  assertEq(fxRead, "fxid1x");
  assertFullTainted(fxRead);
}

// The source keeps no other ranges, for its size. The test relies on lazy
// parsing, so a shell that parses everything eagerly taints the literal and
// fails here.
function lazyFunctionLosesTaint() {
  eval(taint('function fxLazy() { return "inner"; } fxRead = fxLazy();'));
  assertEq(fxRead, "inner");
  assertNotTainted(fxRead);
}

runTaintTest(literalsKeepTaint);
runTaintTest(identifierWithTheSameText);
runTaintTest(lazyFunctionLosesTaint);

if (typeof reportCompare === "function")
  reportCompare(true, true);
