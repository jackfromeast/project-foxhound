/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Equality of a string tainted by an attacker source with a number is
// recorded as kind "compare" with the number as the key and needle_type
// "number", in every tier, once per comparison. Run this under every tier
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

function assertEveryCall(records, expected, name, perCall = 1) {
  assertEq(records.length, WARMUP * perCall,
           name + ": " + JSON.stringify(records.slice(0, 2)));
  const site = siteOf(records[0]);
  for (const r of records) {
    for (const field of Object.keys(expected)) {
      assertEq(r[field], expected[field], name + " " + field);
    }
    assertEq(r.needle_type, "number", name + " needle_type");
    if (perCall === 1) {
      assertEq(siteOf(r), site, name + " site of tier " + r.tier);
    }
  }
}

function assertSilent(records, name) {
  assertEq(records.length, 0, name + ": " + JSON.stringify(records.slice(0, 2)));
}

function operatorTest() {
  function strictSmall(k) { return k === 5; }
  function strictLarge(k) { return k === 5665; }
  function strictNe(k) { return k !== 5665; }
  function looseEq(k) { return k == 5665; }
  function looseNe(k) { return 5665 != k; }
  function negative(k) { return k === -3; }
  function fraction(k) { return k === 1.5; }
  function negativeZero(k) { return k === -0; }
  function large(k) { return k === 123456789012; }
  const id = attacker("fx5665");
  assertEveryCall(warm(strictSmall, id),
                  {source: "string", operation: "StrictEq", key: "5",
                   present: false}, "=== 5");
  assertEveryCall(warm(strictLarge, id),
                  {operation: "StrictEq", key: "5665", present: false},
                  "=== 5665");
  assertEveryCall(warm(strictNe, id),
                  {operation: "StrictNe", key: "5665", present: false},
                  "!== 5665");
  assertEveryCall(warm(looseEq, attacker("5665")),
                  {operation: "Eq", key: "5665", present: true}, "== hit");
  assertEveryCall(warm(looseEq, id),
                  {operation: "Eq", key: "5665", present: false}, "== miss");
  assertEveryCall(warm(looseNe, attacker("5665")),
                  {operation: "Ne", key: "5665", present: true},
                  "!= with the number first");
  assertEveryCall(warm(negative, id), {key: "-3"}, "=== -3");
  assertEveryCall(warm(fraction, id), {key: "1.5"}, "=== 1.5");
  assertEveryCall(warm(negativeZero, id), {key: "0"}, "=== -0");
  assertEveryCall(warm(large, id), {key: "123456789012"}, "a large number");
}

function variableTest() {
  function strictVar(k, n) { return k === n; }
  function reversed(k, n) { return n === k; }
  const id = attacker("fx77");
  assertEveryCall(warm(strictVar, id, 77), {key: "77", present: false},
                  "number in a variable");
  assertEveryCall(warm(reversed, id, 77.25), {key: "77.25", present: false},
                  "double first");
}

function switchTest() {
  function dense(k) {
    switch (k) {
      case 1: return "a";
      case 2: return "b";
      case 3: return "c";
      case 5: return "e";
      default: return "z";
    }
  }
  function single(k) {
    switch (k) {
      case 7: return 1;
      default: return 0;
    }
  }
  function many(k) {
    switch (k) {
      case 0: case 1: case 2: case 3: case 4: case 5: case 6: case 7:
      case 8: case 9: case 10: case 11: case 12: case 13: case 14: case 15:
      case 16: case 17: case 18: case 19: case 20: case 21: case 22: case 23:
      case 24: case 25: case 26: case 27: case 28: case 29: case 30: case 31:
      case 32: case 33: case 34: case 35: case 36: case 37: case 38: case 39:
        return k;
      default:
        return -1;
    }
  }
  const id = attacker("fx2");
  const records = warm(dense, id);
  for (const key of ["1", "2", "3", "5"]) {
    assertEveryCall(records.filter(r => r.key === key),
                    {operation: "StrictEq", present: false}, "case " + key);
  }
  assertEq(records.filter(r => r.key === "4").length, 0,
           "a hole in the table is no needle");
  assertEveryCall(warm(single, id), {key: "7", operation: "StrictEq"},
                  "one case");
  const capped = warm(many, id);
  assertEq(capped.length, WARMUP * 32, "at most 32 cases per run");
  assertEq(capped.filter(r => r.key === "0").length, WARMUP, "the first case");
  assertEq(capped.filter(r => r.key === "32").length, 0, "past the cap");
  assertEq(dense(5), "e", "a number still finds its case");
  assertEq(dense(attacker("5")), "z", "a string goes to the default");
}

function sparseSwitchTest() {
  // Too sparse for a table, so each label is its own StrictEq.
  function sparse(k) {
    switch (k) {
      case 1: return "a";
      case 1000: return "b";
      case 50000: return "c";
      default: return "z";
    }
  }
  const records = warm(sparse, attacker("fx1000"));
  for (const key of ["1", "1000", "50000"]) {
    const found = records.filter(r => r.key === key);
    assertEq(found.length, WARMUP, "sparse case " + key);
    assertEq(found.every(r => r.operation === "StrictEq" &&
                              r.needle_type === "number"), true,
             "sparse case " + key + " fields");
  }
}

function inlinedSwitchTest() {
  function route(k) {
    switch (k) {
      case 10: return 1;
      case 11: return 2;
      case 12: return 3;
      default: return 0;
    }
  }
  function caller(k) { return route(k) + route(k); }
  const records = warm(caller, attacker("fx11"));
  for (const key of ["10", "11", "12"]) {
    assertEq(records.filter(r => r.key === key).length >= 2 * WARMUP, true,
             "inlined case " + key);
  }
}

function objectIsTest() {
  function isFirst(k) { return Object.is(k, 5665); }
  function isSecond(k) { return Object.is(-1, k); }
  const id = attacker("fx5665");
  assertEveryCall(warm(isFirst, id),
                  {source: "string", operation: "Object.is", key: "5665",
                   present: false}, "Object.is");
  assertEveryCall(warm(isSecond, id), {operation: "Object.is", key: "-1"},
                  "Object.is with the number first");
}

function polymorphicTest() {
  function strict(a, b) { return a === b; }
  function loose(a, b) { return a == b; }
  for (let i = 0; i < WARMUP; i++) {
    strict({}, 5);
    strict(true, 5);
    strict(5, "x");
    loose(true, 5);
    loose("7", 5);
  }
  const id = attacker("fx31");
  assertEveryCall(warm(strict, id, 31), {operation: "StrictEq", key: "31"},
                  "strict stub attached for other pairs");
  assertEveryCall(warm(loose, id, 31), {operation: "Eq", key: "31"},
                  "loose stub attached for other pairs");
  assertEveryCall(warm(strict, 31, id), {operation: "StrictEq", key: "31"},
                  "number first");
}

function arrayTest() {
  function known(k) { return [5665, 7].includes(k); }
  function position(k) { return [1, "two", 3].indexOf(k); }
  const id = attacker("fx5665");
  const records = warm(known, id);
  assertEveryCall(records.filter(r => r.key === "5665"),
                  {source: "Array", operation: "includes", present: false},
                  "includes 5665");
  assertEveryCall(records.filter(r => r.key === "7"),
                  {source: "Array", operation: "includes", present: false},
                  "includes 7");
  const mixed = warm(position, id);
  assertEq(mixed.filter(r => r.needle_type === "number").length, WARMUP * 2,
           "number elements");
  assertEq(mixed.filter(r => r.key === "two" && !("needle_type" in r)).length,
           WARMUP, "string elements keep their records");
  function lastPosition(k) { return [7, 8].lastIndexOf(k); }
  const last = warm(lastPosition, id);
  assertEq(last.length, WARMUP * 2, "lastIndexOf");
  assertEq(last[0].key + "," + last[1].key, "8,7", "lastIndexOf order");
  const proxy = new Proxy([5665, 7], {});
  function proxied(k) { return proxy.includes(k); }
  const slow = warm(proxied, id);
  assertEq(slow.length, WARMUP * 2, "proxy includes");
  assertEq(slow.every(r => r.needle_type === "number"), true, "proxy fields");
}

function cookieTest() {
  if (typeof setInputCompareCookies !== "function") {
    return;
  }
  function strictEq(k) { return k === 5665; }
  const cookie = String.tainted("fx5665", "document.cookie");
  setInputCompareCookies(true);
  try {
    assertEveryCall(warm(strictEq, cookie), {key: "5665"},
                    "a cookie input with the cookie pref on");
  } finally {
    setInputCompareCookies(false);
  }
  assertSilent(warm(strictEq, cookie), "a cookie input with the pref off");
}

function silentTest() {
  function lessThan(k) { return k < 5665; }
  function converted(k) { return Number(k) === 5665; }
  function unary(k) { return +k == 5665; }
  function strictEq(k) { return k === 5665; }
  function isTrue(k) { return k == true; }
  function notANumber(k) { return k == NaN; }
  function bothNumbers(k) { return k.length === 6; }
  const id = attacker("fx5665");
  assertSilent(warm(lessThan, id), "<");
  assertSilent(warm(converted, id), "Number(s) === n");
  assertSilent(warm(unary, id), "+s == n");
  assertSilent(warm(isTrue, id), "s == true");
  assertSilent(warm(notANumber, id), "NaN");
  assertSilent(warm(bothNumbers, id), "two numbers");
  assertSilent(warm(strictEq, String.tainted("fx5665", "localStorage.getItem")),
               "storage");
  assertSilent(warm(strictEq, String.tainted("fx5665")), "manual source");
  assertSilent(warm(strictEq, "fx5665"), "untainted");
  assertSilent(warm(k => [k].indexOf(5665), id),
               "a number search element in an array of inputs");
}

function prefOffTest() {
  function strictEq(k) { return k === 4242; }
  setInputComparisonsEnabled(false);
  try {
    assertSilent(warm(strictEq, attacker("fx4242")), "pref off");
  } finally {
    setInputComparisonsEnabled(true);
  }
  assertEveryCall(warm(strictEq, attacker("fx4242")), {key: "4242"},
                  "pref on again");
}

if (typeof setInputComparisonsEnabled === "function") {
  setInputComparisonsEnabled(true);
  try {
    operatorTest();
    variableTest();
    switchTest();
    sparseSwitchTest();
    inlinedSwitchTest();
    objectIsTest();
    polymorphicTest();
    arrayTest();
    cookieTest();
    silentTest();
    prefOffTest();
  } finally {
    setInputRecording(false);
    setInputComparisonsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
