/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// search, match, matchAll, replace, replaceAll and split with a string needle
// record the needle in every tier, once per search and at one site. Run this
// under every tier configuration: jstests.py --jitflags=all non262/taint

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

// Each call makes the listed [source, operation, key, present] records.
function assertPerCall(recs, expected, name) {
  assertEq(recs.length, WARMUP * expected.length,
           name + ": " + JSON.stringify(recs.slice(0, 4)));
  if (recs.length === 0) {
    return;
  }
  const sites = expected.map((_, i) => siteOf(recs[i]));
  for (let i = 0; i < recs.length; i++) {
    const r = recs[i];
    const [source, operation, key, present] = expected[i % expected.length];
    assertEq(r.source, source, name);
    assertEq(r.operation, operation, name + " record " + i);
    assertEq(r.key, key, name + " record " + i);
    assertEq(r.present, present, name + " record " + i);
    assertEq(siteOf(r), sites[i % expected.length],
             name + " site of tier " + r.tier);
  }
}

const INPUT = attacker("?zip=1&city=2&radius=5&fxdecoy=1");

function searchString(s) { return s.search("zip="); }
function matchString(s) { return s.match("city=") !== null; }
function matchAllString(s) { return [...s.matchAll("&")].length; }
function replaceString(s) { return s.replace("radius=", "r="); }
function replaceCallable(s) { return s.replace("radius=", () => "r="); }
function replaceAllString(s) { return s.replaceAll("+", " "); }
function replaceAllCallable(s) { return s.replaceAll("&", () => ";"); }
function splitString(s) { return s.split("&").length; }
function splitLimit(s) { return s.split("&", 1).length; }
function splitMissing(s) { return s.split("#").length; }
function splitJoin(s) { return s.split("&").join(","); }

function stringNeedleTest() {
  assertPerCall(records(searchString, INPUT),
                [["string", "search", "zip=", true]], "search");
  assertPerCall(records(matchString, INPUT),
                [["string", "match", "city=", true]], "match");
  // matchAll builds a global RegExp, so the engine's loop ends with a miss,
  // which is not recorded.
  assertPerCall(records(matchAllString, INPUT),
                [["RegExp", "matchAll", "&", true],
                 ["RegExp", "matchAll", "&", true],
                 ["RegExp", "matchAll", "&", true]], "matchAll");
  assertPerCall(records(replaceString, INPUT),
                [["string", "replace", "radius=", true]], "replace");
  assertPerCall(records(replaceCallable, INPUT),
                [["string", "replace", "radius=", true]],
                "replace with a function");
  assertPerCall(records(replaceAllString, INPUT),
                [["string", "replaceAll", "+", false]], "replaceAll");
  assertPerCall(records(replaceAllCallable, INPUT),
                [["string", "replaceAll", "&", true],
                 ["string", "replaceAll", "&", true],
                 ["string", "replaceAll", "&", true]],
                "replaceAll with a function");
  assertPerCall(records(splitString, INPUT),
                [["string", "split", "&", true]], "split");
  assertPerCall(records(splitLimit, INPUT),
                [["string", "split", "&", true]], "split with a limit");
  assertPerCall(records(splitMissing, INPUT),
                [["string", "split", "#", false]], "split without a match");
  assertPerCall(records(splitJoin, INPUT),
                [["string", "split", "&", true]], "split and join");
}

function silentTest() {
  function splitEmpty(s) { return s.split("").length; }
  function anchor(s) { return "x".anchor(s); }
  function notFlat(s) { return s.search("zip=."); }
  assertPerCall(records(splitEmpty, attacker("ab")), [], "empty separator");
  assertPerCall(records(anchor, attacker('a"b')), [],
                "EscapeAttributeValue's replaceAll");
  assertPerCall(records(replaceString, "?radius=1"), [], "untainted");
  assertPerCall(records(notFlat, INPUT),
                [["RegExp", "search", "zip=.", true]],
                "a search string that is not flat runs as a RegExp");
}

// Code warmed with the pref off records nothing, and records once the pref
// is turned on.
function prefTest() {
  function splitOff(s) { return s.split("&").length; }
  function replaceAllOff(s) { return s.replaceAll("+", " "); }
  function replaceOff(s) { return s.replace("radius=", "r="); }
  setInputComparisonsEnabled(false);
  assertPerCall(records(splitOff, INPUT), [], "split, pref off");
  assertPerCall(records(replaceAllOff, INPUT), [], "replaceAll, pref off");
  assertPerCall(records(replaceOff, INPUT), [], "replace, pref off");
  setInputComparisonsEnabled(true);
  assertPerCall(records(splitOff, INPUT), [["string", "split", "&", true]],
                "split, pref on again");
  assertPerCall(records(replaceAllOff, INPUT),
                [["string", "replaceAll", "+", false]],
                "replaceAll, pref on again");
  assertPerCall(records(replaceOff, INPUT),
                [["string", "replace", "radius=", true]],
                "replace, pref on again");
}

if (typeof setInputComparisonsEnabled === "function") {
  setInputComparisonsEnabled(true);
  try {
    stringNeedleTest();
    silentTest();
    prefTest();
  } finally {
    setInputRecording(false);
    setInputComparisonsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
