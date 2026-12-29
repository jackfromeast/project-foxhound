/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Comparisons that Ion would fold into char code, length, startsWith or
// endsWith tests stay string comparisons while comparisons are recorded, and
// a character of a tainted string keeps its taint in every tier. Run this
// under every tier configuration: jstests.py --jitflags=all non262/taint

const WARMUP = 3000;

function attacker(value) {
  return String.tainted(value, "location.search");
}

function siteOf(r) {
  return [r.filename, r.line, r.column, r.sourceId, r.sourceStart,
          r.pcOffset].join(":");
}

function warm(fn, input) {
  setInputRecording(true);
  try {
    for (let i = 0; i < WARMUP; i++) {
      fn(input);
    }
    return drainInputRecords().filter(r => r.kind === "compare");
  } finally {
    setInputRecording(false);
  }
}

function assertEveryCall(records, key, present, name) {
  assertEq(records.length, WARMUP,
           name + ": " + JSON.stringify(records.slice(0, 2)));
  const site = siteOf(records[0]);
  for (const r of records) {
    assertEq(r.operation, "StrictEq", name);
    assertEq(r.key, key, name);
    assertEq(r.present, present, name);
    assertEq(siteOf(r), site, name + " site of tier " + r.tier);
  }
}

function firstChar(s) { return s[0] === "?"; }
function charAtSecond(s) { return s.charAt(1) === "v"; }
function prefixSubstring(s) { return s.substring(0, 5) === "?view"; }
function suffixSlice(s) { return s.slice(-2) === "=1"; }
function lastAt(s) { return s.at(-1) === "1"; }
function firstSlice(s) { return s.slice(0, 1) === "?"; }
function lastSubstr(s) { return s.substr(-1) === "1"; }
function isEmpty(s) { return s === ""; }

function foldTest() {
  const present = attacker("?view=1");
  const absent = attacker("#fxdecoy");
  assertEveryCall(warm(firstChar, present), "?", true, "s[0] hit");
  assertEveryCall(warm(firstChar, absent), "?", false, "s[0] miss");
  assertEveryCall(warm(charAtSecond, present), "v", true, "charAt");
  assertEveryCall(warm(prefixSubstring, present), "?view", true, "substring");
  assertEveryCall(warm(prefixSubstring, absent), "?view", false,
                  "substring miss");
  assertEveryCall(warm(suffixSlice, present), "=1", true, "slice");
  assertEveryCall(warm(lastAt, present), "1", true, "at");
  assertEveryCall(warm(firstSlice, present), "?", true, "slice of one");
  assertEveryCall(warm(firstSlice, absent), "?", false, "slice of one, miss");
  assertEveryCall(warm(lastSubstr, present), "1", true, "substr of one");
  assertEq(warm(isEmpty, present).length, 0, "empty needle");
}

// Reading .taint is slow in the interpreter, so the warm loops check a
// sample of their iterations, the last ones included.
function checked(i) {
  return i % 97 === 0 || i >= WARMUP - 3;
}

function charTaintTest() {
  function first(s) { return s[0]; }
  function second(s) { return s.charAt(1); }
  function last(s) { return s.at(-1); }
  function code(s) { return s.charCodeAt(0); }
  const input = attacker("?view=1");
  for (let i = 0; i < WARMUP; i++) {
    const a = first(input);
    const b = second(input);
    const c = last(input);
    if (checked(i)) {
      assertTainted(a);
      assertTainted(b);
      assertTainted(c);
    }
    assertEq(code(input), 63);
    assertEq(first("abc"), "a");
    assertEq(second("abc"), "b");
    assertEq(last("abc"), "c");
  }
}

function mixedSiteTest() {
  function first(s) { return s[0]; }
  for (let i = 0; i < WARMUP; i++) {
    assertEq(first("abc"), "a");
  }
  const input = attacker("xyz");
  for (let i = 0; i < WARMUP; i++) {
    const a = first(input);
    if (checked(i)) {
      assertTainted(a);
    }
    assertEq(first("abc"), "a");
  }
}

if (typeof setInputComparisonsEnabled === "function") {
  setInputComparisonsEnabled(true);
  try {
    foldTest();
    charTaintTest();
    mixedSiteTest();
  } finally {
    setInputRecording(false);
    setInputComparisonsEnabled(false);
  }
}

charTaintTest();

if (typeof reportCompare === "function")
  reportCompare(true, true);
