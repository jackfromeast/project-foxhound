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
function includesFrom(s) { return s.includes("?view", 1); }
function indexOfDebug(s) { return s.indexOf("debug="); }
function indexOfQ(s) { return s.indexOf("?v"); }
function indexOfFrom(s) { return s.indexOf("?view", 1); }
function lastIndexOfPage(s) { return s.lastIndexOf("page="); }
function lastIndexOfBefore(s) { return s.lastIndexOf("page=", 2); }
function startsWithUtm(s) { return s.startsWith("utm_"); }
function startsAt(s) { return s.startsWith("view=", 1); }
function endsWithUrl(s) { return s.endsWith("_url"); }
function endsBefore(s) { return s.endsWith("=1", 7); }
function startsAtZero(s) { return s.indexOf("?v") === 0; }
function longNeedle(s) { return s.startsWith("a_needle_longer_than_the_input"); }
function longLast(s) { return s.lastIndexOf("a_needle_longer_than_the_input"); }
function longEnd(s) { return s.endsWith("a_needle_longer_than_the_input"); }

// Of a search in a part of the text, whose answer the whole text can deny.
function positionsTest() {
  const input = attacker("?view=1&page=4");
  for (const [search, position] of [
    [s => s.includes("?view", 1), 1],
    [s => s.indexOf("?view", 3), 3],
    [s => s.lastIndexOf("page=", 2), 2],
    [s => s.startsWith("view=", 1), 1],
    [s => s.startsWith("none", 1), 1],
    [s => s.endsWith("=1", 7), 7],
    [s => s.indexOf("?view", 99), 14],
    [s => { const all = /view/g; all.lastIndex = 5; all.test(s); }, 5],
    // The whole text gives the same.
    [s => s.indexOf("page=", 3)],
    [s => s.lastIndexOf("?view", 3)],
    [s => s.indexOf("none")],
    [s => s.indexOf("none", 0)],
    [s => s.lastIndexOf("none", 9), 9],
    [s => s.lastIndexOf("none", 10)],
    [s => s.lastIndexOf("none", 99)],
    [s => s.startsWith("?view", 0)],
    [s => s.endsWith("=4", 14)],
    [s => /none/g.test(s)],
  ]) {
    const recs = records(search, input);
    assertEq(recs.length, WARMUP, `${search}`);
    assertEq(recs.every(r => r.position === position), true,
             `${search}: ${recs[0].position}`);
  }
}

function hitsAndMissesTest() {
  const input = attacker("?view=1&admin=2&debug=3&page=4&utm_x=5&tab=6");
  assertPerCall(records(includesAdmin, input), [["includes", "admin", true]],
                "includes");
  assertPerCall(records(includesAmp, input), [["includes", "&", true]],
                "one-character includes");
  // Each position case gives the other result when the position is ignored.
  assertPerCall(records(includesFrom, input), [["includes", "?view", false]],
                "includes from a position");
  assertPerCall(records(indexOfDebug, input), [["indexOf", "debug=", true]],
                "indexOf");
  assertPerCall(records(indexOfQ, input), [["indexOf", "?v", true]],
                "two-character indexOf");
  assertPerCall(records(indexOfFrom, input), [["indexOf", "?view", false]],
                "indexOf from a position");
  assertPerCall(records(lastIndexOfPage, input),
                [["lastIndexOf", "page=", true]], "lastIndexOf");
  assertPerCall(records(lastIndexOfBefore, input),
                [["lastIndexOf", "page=", false]],
                "lastIndexOf before a position");
  assertPerCall(records(startsWithUtm, attacker("utm_source")),
                [["startsWith", "utm_", true]], "startsWith");
  assertPerCall(records(startsAt, input), [["startsWith", "view=", true]],
                "startsWith from a position");
  assertPerCall(records(endsWithUrl, attacker("redirect_url")),
                [["endsWith", "_url", true]], "endsWith");
  assertPerCall(records(endsBefore, input), [["endsWith", "=1", true]],
                "endsWith before a position");
  assertPerCall(records(startsAtZero, input), [["indexOf", "?v", true]],
                "indexOf === 0 stays an indexOf");
  assertPerCall(records(longNeedle, attacker("short")),
                [["startsWith", "a_needle_longer_than_the_input", false]],
                "needle longer than the input");
  assertPerCall(records(longLast, attacker("short")),
                [["lastIndexOf", "a_needle_longer_than_the_input", false]],
                "lastIndexOf with a needle longer than the input");
  assertPerCall(records(longEnd, attacker("short")),
                [["endsWith", "a_needle_longer_than_the_input", false]],
                "endsWith with a needle longer than the input");
}

function silentTest() {
  function reverse(s) { return "debug,admin".includes(s); }
  function itself(s) { return s.includes(s); }
  function empty(s) { return s.includes(""); }
  const input = attacker("?admin=1");
  assertPerCall(records(reverse, input), [], "reverse direction");
  assertPerCall(records(itself, input), [], "the input itself");
  assertPerCall(records(empty, input), [], "empty needle");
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

// Code warmed with the pref off records nothing, and records once the pref
// is turned on.
function prefTest() {
  function includesOff(s) { return s.includes("admin"); }
  function indexOfOff(s) { return s.indexOf("&"); }
  function startsWithOff(s) { return s.startsWith("?view"); }
  const input = attacker("?view=1&admin=2");
  setInputComparisonsEnabled(false);
  assertPerCall(records(includesOff, input), [], "includes, pref off");
  assertPerCall(records(indexOfOff, input), [], "indexOf, pref off");
  assertPerCall(records(startsWithOff, input), [], "startsWith, pref off");
  setInputComparisonsEnabled(true);
  assertPerCall(records(includesOff, input), [["includes", "admin", true]],
                "includes, pref on again");
  assertPerCall(records(indexOfOff, input), [["indexOf", "&", true]],
                "indexOf, pref on again");
  assertPerCall(records(startsWithOff, input),
                [["startsWith", "?view", true]], "startsWith, pref on again");
}

if (typeof setInputComparisonsEnabled === "function") {
  setInputComparisonsEnabled(true);
  try {
    hitsAndMissesTest();
    positionsTest();
    silentTest();
    selfHostedTest();
    prefTest();
  } finally {
    setInputRecording(false);
    setInputComparisonsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
