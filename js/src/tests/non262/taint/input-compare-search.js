/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// String.prototype includes, indexOf, lastIndexOf, startsWith and endsWith
// record a search of an attacker-tainted string in every tier, once per call
// and at one site, with and without a position. Run this under every tier
// configuration: jstests.py --jitflags=all non262/taint

const WARMUP = 3000;

function attacker(value) {
  return String.tainted(value, "location.search");
}

function siteOf(r) {
  return [r.filename, r.line, r.column, r.sourceId, r.sourceStart,
          r.pcOffset].join(":");
}

function records(fn, ...args) {
  setInputRecording(true);
  try {
    for (let i = 0; i < WARMUP; i++) {
      fn(...args);
    }
    return drainInputRecords().filter(r => r.kind === "compare");
  } finally {
    setInputRecording(false);
  }
}

// Each call makes the listed [operation, key, present] records, in order.
function assertPerCall(recs, expected, name) {
  assertEq(recs.length, WARMUP * expected.length,
           name + ": " + JSON.stringify(recs.slice(0, 4)));
  if (recs.length === 0) {
    return;
  }
  const sites = expected.map((_, i) => siteOf(recs[i]));
  for (let i = 0; i < recs.length; i++) {
    const r = recs[i];
    const [operation, key, present] = expected[i % expected.length];
    assertEq(r.source, "string", name);
    assertEq(r.operation, operation, name + " record " + i);
    assertEq(r.key, key, name + " record " + i);
    assertEq(r.present, present, name + " record " + i);
    assertEq(siteOf(r), sites[i % expected.length],
             name + " site of tier " + r.tier);
  }
}

function includesAdmin(s) { return s.includes("admin"); }
function includesAmp(s) { return s.includes("&"); }
function includesFrom(s) { return s.includes("lang=", 1); }
function indexOfDebug(s) { return s.indexOf("debug="); }
function indexOfQ(s) { return s.indexOf("?v"); }
function indexOfFrom(s) { return s.indexOf("sort=", 1); }
function lastIndexOfPage(s) { return s.lastIndexOf("page="); }
function startsWithUtm(s) { return s.startsWith("utm_"); }
function startsAt(s) { return s.startsWith("tab=", 1); }
function endsWithUrl(s) { return s.endsWith("_url"); }
function endsBefore(s) { return s.endsWith("=1", s.length); }
function startsAtZero(s) { return s.indexOf("?v") === 0; }
function longNeedle(s) { return s.startsWith("a_needle_longer_than_the_input"); }

function hitsAndMissesTest() {
  const input = attacker("?view=1&admin=2&debug=3&page=4&utm_x=5&tab=6");
  assertPerCall(records(includesAdmin, input), [["includes", "admin", true]],
                "includes");
  assertPerCall(records(includesAmp, input), [["includes", "&", true]],
                "one-character includes");
  assertPerCall(records(includesFrom, input), [["includes", "lang=", false]],
                "includes from a position");
  assertPerCall(records(indexOfDebug, input), [["indexOf", "debug=", true]],
                "indexOf");
  assertPerCall(records(indexOfQ, input), [["indexOf", "?v", true]],
                "two-character indexOf");
  assertPerCall(records(indexOfFrom, input), [["indexOf", "sort=", false]],
                "indexOf from a position");
  assertPerCall(records(lastIndexOfPage, input),
                [["lastIndexOf", "page=", true]], "lastIndexOf");
  assertPerCall(records(startsWithUtm, attacker("utm_source")),
                [["startsWith", "utm_", true]], "startsWith");
  assertPerCall(records(startsAt, input), [["startsWith", "tab=", false]],
                "startsWith from a position");
  assertPerCall(records(endsWithUrl, attacker("redirect_url")),
                [["endsWith", "_url", true]], "endsWith");
  assertPerCall(records(endsBefore, input), [["endsWith", "=1", false]],
                "endsWith before a position");
  assertPerCall(records(startsAtZero, input), [["indexOf", "?v", true]],
                "indexOf === 0 stays an indexOf");
  assertPerCall(records(longNeedle, attacker("short")),
                [["startsWith", "a_needle_longer_than_the_input", false]],
                "needle longer than the input");
}

function silentTest() {
  function reverse(s) { return "debug,admin".includes(s); }
  function itself(s) { return s.includes(s); }
  function empty(s) { return s.includes(""); }
  function bothInputs(s, t) { return s.includes(t); }
  const input = attacker("?admin=1");
  assertPerCall(records(reverse, input), [], "reverse direction");
  assertPerCall(records(itself, input), [], "the input itself");
  assertPerCall(records(empty, input), [], "empty needle");
  assertPerCall(records(bothInputs, input, attacker("admin")), [],
                "an input needle");
  assertPerCall(records(includesAdmin, String.tainted("?admin=1",
                                                      "document.cookie")),
                [], "cookie");
  assertPerCall(records(includesAdmin, "?admin=1"), [], "untainted");
}

function selfHostedTest() {
  // Searches inside self-hosted code make no record of their own.
  function padded(s) { return s.padStart(20, "-"); }
  function flags(s) { return new RegExp("x", "g").flags; }
  assertPerCall(records(padded, attacker("abc")), [], "padStart");
  assertPerCall(records(flags, attacker("abc")), [], "flags");
}

if (typeof setInputComparisonsEnabled === "function") {
  setInputComparisonsEnabled(true);
  try {
    hitsAndMissesTest();
    silentTest();
    selfHostedTest();
  } finally {
    setInputRecording(false);
    setInputComparisonsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
