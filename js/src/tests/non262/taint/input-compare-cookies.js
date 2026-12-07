/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// While setInputCompareCookies(true), as in Gecko by default, a comparison
// whose input carries only cookie taint is recorded in every tier, with the
// other string as the key. A cookie value never becomes a key, and storage
// values stay silent. Run this under every tier configuration:
// jstests.py --jitflags=all non262/taint

const WARMUP = 3000;

function cookie(value, source = "document.cookie") {
  return String.tainted(value, source);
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

function assertEveryCall(records, perCall, expected, name) {
  assertEq(records.length, WARMUP * perCall,
           name + ": " + JSON.stringify(records.slice(0, 2)));
  for (const r of records) {
    for (const field of Object.keys(expected)) {
      assertEq(r[field], expected[field], name + " " + field);
    }
  }
}

function assertSilent(records, name) {
  assertEq(records.length, 0, name + ": " + JSON.stringify(records.slice(0, 2)));
}

function strictEq(k) {
  return k === "consent";
}

function looseNe(k) {
  return k != "consent";
}

function startsWithPrefix(k) {
  return k.startsWith("fx_");
}

function regexpTest(k) {
  return /^yes$/.test(k);
}

function allowlist(k) {
  return ["no", "yes"].includes(k);
}

function bothSides(k, c) {
  return k === c;
}

function recordsTest() {
  assertEveryCall(warm(strictEq, cookie("accepted")), 1,
                  {source: "string", operation: "StrictEq", key: "consent",
                   present: false}, "strict equality");
  assertEveryCall(warm(strictEq, cookie("consent", "cookieStore.get")), 1,
                  {source: "string", operation: "StrictEq", key: "consent",
                   present: true}, "cookieStore value");
  assertEveryCall(warm(looseNe, cookie("accepted")), 1,
                  {source: "string", operation: "Ne", key: "consent",
                   present: false}, "loose inequality");
  assertEveryCall(warm(startsWithPrefix, cookie("fx_session")), 1,
                  {source: "string", operation: "startsWith", key: "fx_",
                   present: true}, "search");
  assertEveryCall(warm(regexpTest, cookie("no")), 1,
                  {source: "RegExp", operation: "test", key: "^yes$",
                   present: false}, "RegExp");
  const array = warm(allowlist, cookie("maybe"));
  assertEveryCall(array, 2, {source: "Array", operation: "includes",
                             present: false}, "Array search");
  assertEq(array.filter(r => r.key === "yes").length, WARMUP,
           "every element is a key");
}

function silentTest() {
  assertSilent(warm(bothSides, String.tainted("csrf", "location.search"),
                    cookie("csrf")),
               "a cookie needle never becomes a key");
  assertSilent(warm(bothSides, cookie("a"), cookie("b")), "two cookie inputs");
  assertSilent(warm(strictEq, String.tainted("consent",
                                             "localStorage.getItem")),
               "storage");
  assertSilent(warm(strictEq, String.tainted("consent", "StorageEvent")),
               "storage event");
}

function prefOffTest() {
  setInputCompareCookies(false);
  try {
    assertSilent(warm(strictEq, cookie("accepted")), "pref off");
    assertEveryCall(warm(strictEq, String.tainted("x", "location.hash")), 1,
                    {operation: "StrictEq", key: "consent"},
                    "URL input with the pref off");
  } finally {
    setInputCompareCookies(true);
  }
  assertEveryCall(warm(strictEq, cookie("accepted")), 1,
                  {operation: "StrictEq", key: "consent"}, "pref on again");
}

if (typeof setInputCompareCookies === "function") {
  setInputComparisonsEnabled(true);
  setInputCompareCookies(true);
  try {
    recordsTest();
    silentTest();
    prefOffTest();
  } finally {
    setInputRecording(false);
    setInputCompareCookies(false);
    setInputComparisonsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
