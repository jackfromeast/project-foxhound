/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Equality on a string tainted by an attacker source is recorded as kind
// "compare" in every tier, once per comparison, with the same fields and the
// same site (line, column and pc) in each tier. Run this under every tier
// configuration: jstests.py --jitflags=all non262/taint

const WARMUP = 3000;

function attacker(value) {
  return String.tainted(value, "location.search");
}

function siteOf(r) {
  return [r.filename, r.line, r.column, r.sourceId, r.sourceStart,
          r.pcOffset].join(":");
}

function compareRecords(run) {
  setInputRecording(true);
  try {
    run();
    return drainInputRecords().filter(r => r.kind === "compare");
  } finally {
    setInputRecording(false);
  }
}

function warm(fn, ...args) {
  return compareRecords(() => {
    for (let i = 0; i < WARMUP; i++) {
      fn(...args);
    }
  });
}

// Every record has the expected fields and the same site, and there is one
// per call.
function assertEveryCall(records, expected, name) {
  assertEq(records.length, WARMUP,
           name + ": " + JSON.stringify(records.slice(0, 2)));
  const site = siteOf(records[0]);
  for (const r of records) {
    assertEq(r.source, expected.source, name);
    assertEq(r.operation, expected.operation, name);
    assertEq(r.key, expected.key, name);
    assertEq(r.present, expected.present, name);
    assertEq("flags" in r, false, name);
    if ("value" in expected) {
      assertEq(r.value, expected.value, name);
    }
    assertEq(siteOf(r), site, name + " site of tier " + r.tier);
  }
}

function assertSilent(records, name) {
  assertEq(records.length, 0, name + ": " + JSON.stringify(records.slice(0, 2)));
}

function strictEq(k) { return k === "loopname"; }
function strictNe(k) { return k !== "skip"; }
function looseEq(k) { return k == "loose"; }
function looseNe(k) { return k != "other"; }
function literalFirst(k) { return "rev" === k; }
function sameValue(k) { return Object.is(k, "same"); }
function longLiteral(k) {
  return k === "a_parameter_name_longer_than_thirty_two_bytes";
}
function twoByteLiteral(k) { return k === "\u20ac"; }
function discarded(k) { k === "dce"; }
function viaReflect(k) { return Reflect.apply(Object.is, null, [k, "same"]); }
function inCallback(k) { return ["back", "next"].some(x => x === k); }

function operatorTest() {
  const decoy = attacker("fxdecoy");
  assertEveryCall(warm(strictEq, decoy),
                  {source: "string", operation: "StrictEq", key: "loopname",
                   present: false, value: "fxdecoy"}, "=== miss");
  assertEveryCall(warm(strictEq, attacker("loopname")),
                  {source: "string", operation: "StrictEq", key: "loopname",
                   present: true}, "=== hit");
  assertEveryCall(warm(strictNe, attacker("skip")),
                  {source: "string", operation: "StrictNe", key: "skip",
                   present: true}, "!== equal");
  assertEveryCall(warm(strictNe, decoy),
                  {source: "string", operation: "StrictNe", key: "skip",
                   present: false}, "!== different");
  assertEveryCall(warm(looseEq, decoy),
                  {source: "string", operation: "Eq", key: "loose",
                   present: false}, "==");
  assertEveryCall(warm(looseNe, attacker("other")),
                  {source: "string", operation: "Ne", key: "other",
                   present: true}, "!=");
  assertEveryCall(warm(literalFirst, decoy),
                  {source: "string", operation: "StrictEq", key: "rev",
                   present: false}, "literal first");
  assertEveryCall(warm(longLiteral, decoy),
                  {source: "string", operation: "StrictEq",
                   key: "a_parameter_name_longer_than_thirty_two_bytes",
                   present: false}, "long literal");
  assertEveryCall(warm(twoByteLiteral, decoy),
                  {source: "string", operation: "StrictEq", key: "\u20ac",
                   present: false}, "two-byte literal");
  assertEveryCall(warm(discarded, decoy),
                  {source: "string", operation: "StrictEq", key: "dce",
                   present: false}, "discarded result");
}

function objectIsTest() {
  assertEveryCall(warm(sameValue, attacker("fxdecoy")),
                  {source: "string", operation: "Object.is", key: "same",
                   present: false}, "Object.is miss");
  assertEveryCall(warm(sameValue, attacker("same")),
                  {source: "string", operation: "Object.is", key: "same",
                   present: true}, "Object.is hit");
  assertEveryCall(warm(viaReflect, attacker("fxdecoy")),
                  {source: "string", operation: "Object.is", key: "same",
                   present: false}, "Reflect.apply(Object.is)");
}

function switchTest() {
  function route(k) {
    switch (k) {
      case "view":
        return 1;
      case "id":
        return 2;
      default:
        return 0;
    }
  }
  const records = warm(route, attacker("id"));
  const view = records.filter(r => r.key === "view");
  const id = records.filter(r => r.key === "id");
  assertEveryCall(view, {source: "string", operation: "StrictEq", key: "view",
                         present: false}, "case view");
  assertEveryCall(id, {source: "string", operation: "StrictEq", key: "id",
                       present: true}, "case id");
  assertEq(siteOf(view[0]) !== siteOf(id[0]), true, "one site per case");
}

function toPrimitiveTest() {
  const needle = {toString() { return "obj"; }};
  function looseObject(k) { return k == needle; }
  assertEveryCall(warm(looseObject, attacker("fxdecoy")),
                  {source: "string", operation: "Eq", key: "obj",
                   present: false}, "== after ToPrimitive");
}

function polymorphicTest() {
  // A site that sees strings, numbers and null compiles to an Ion IC in Ion,
  // whose fallback and string stub record too.
  function poly(k) { return k === "poly"; }
  const decoy = attacker("fxdecoy");
  const inputs = [decoy, 7, null, {}, decoy, 1.5];
  setInputRecording(true);
  let strings = 0;
  try {
    for (let i = 0; i < WARMUP; i++) {
      const input = inputs[i % inputs.length];
      if (typeof input === "string") {
        strings++;
      }
      poly(input);
    }
    const records = drainInputRecords().filter(r => r.kind === "compare");
    assertEq(records.length, strings, "one record per string comparison");
    const site = siteOf(records[0]);
    for (const r of records) {
      assertEq(r.key, "poly");
      assertEq(r.present, false);
      assertEq(siteOf(r), site, "site of tier " + r.tier);
    }
  } finally {
    setInputRecording(false);
  }
}

function callbackTest() {
  const records = warm(inCallback, attacker("next"));
  assertEveryCall(records.filter(r => r.key === "back"),
                  {source: "string", operation: "StrictEq", key: "back",
                   present: false}, "callback miss");
  assertEveryCall(records.filter(r => r.key === "next"),
                  {source: "string", operation: "StrictEq", key: "next",
                   present: true}, "callback hit");
}

function silentTest() {
  const decoy = attacker("fxdecoy");
  function isEmpty(k) { return k === ""; }
  function samePointer(k) { return k === k; }
  function bothInputs(k, other) { return k === other; }
  assertSilent(warm(isEmpty, decoy), "empty needle");
  assertSilent(warm(samePointer, decoy), "same string");
  assertSilent(warm(bothInputs, decoy, attacker("other")), "both inputs");
  assertSilent(warm(strictEq, String.tainted("fxdecoy", "document.cookie")),
               "cookie");
  assertSilent(warm(strictEq, String.tainted("fxdecoy",
                                             "localStorage.getItem")),
               "storage");
  assertSilent(warm(strictEq, String.tainted("fxdecoy")), "manual source");
  assertSilent(warm(strictEq, "fxdecoy"), "untainted");
  assertSilent(warm(strictEq, 42), "number");
}

function cookieInNeedleTest() {
  function compareCookie(k, c) { return k === c; }
  assertSilent(warm(compareCookie, attacker("csrf"),
                    String.tainted("csrf", "document.cookie")),
               "a cookie needle never becomes a key");
}

function mixedTaintTest() {
  const mixed = attacker("ab") + String.tainted("cd", "document.cookie");
  const records = warm(strictEq, mixed);
  assertEveryCall(records, {source: "string", operation: "StrictEq",
                            key: "loopname", present: false},
                  "URL and cookie taint");
}

function prefOffTest() {
  setInputComparisonsEnabled(false);
  try {
    assertSilent(warm(strictEq, attacker("loopname")), "pref off");
  } finally {
    setInputComparisonsEnabled(true);
  }
  assertEveryCall(warm(strictEq, attacker("loopname")),
                  {source: "string", operation: "StrictEq", key: "loopname",
                   present: true}, "pref on again");
}

if (typeof setInputComparisonsEnabled === "function") {
  setInputComparisonsEnabled(true);
  try {
    operatorTest();
    objectIsTest();
    switchTest();
    toPrimitiveTest();
    polymorphicTest();
    callbackTest();
    silentTest();
    cookieInNeedleTest();
    mixedTaintTest();
    prefOffTest();
  } finally {
    setInputRecording(false);
    setInputComparisonsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
