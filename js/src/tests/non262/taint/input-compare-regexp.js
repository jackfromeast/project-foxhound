/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A RegExp run on an attacker-tainted string is recorded with its source as
// the key, its flags, and the RegExp or String method the page called, in
// every tier, once per run and at one site. Run this under every tier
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

// Each call makes the listed [operation, key, flags, present] records.
function assertPerCall(recs, expected, name) {
  assertEq(recs.length, WARMUP * expected.length,
           name + ": " + JSON.stringify(recs.slice(0, 4)));
  if (recs.length === 0) {
    return;
  }
  const sites = expected.map((_, i) => siteOf(recs[i]));
  for (let i = 0; i < recs.length; i++) {
    const r = recs[i];
    const [operation, key, flags, present] = expected[i % expected.length];
    assertEq(r.source, "RegExp", name);
    assertEq(r.operation, operation, name + " record " + i);
    assertEq(r.key, key, name + " record " + i);
    assertEq(r.flags, flags, name + " record " + i);
    assertEq(r.present, present, name + " record " + i);
    assertEq(siteOf(r), sites[i % expected.length],
             name + " site of tier " + r.tier);
  }
}

const INPUT = attacker("?debug=3&admin=1&lang=en&guest1=a&guest2=b&fxdecoy=1");
const GLOBAL = /([^?&=]+)=([^&]*)/g;
const STICKY = /debug=/y;
const DYNAMIC = new RegExp("[?&]" + "trace" + "=", "i");

function testIgnoreCase(s) { return /[?&]ADMIN=/i.test(s); }
function execPlain(s) { return /[?&]lang=([^&]*)/.exec(s) !== null; }
function execGlobal(s) {
  let n = 0;
  GLOBAL.lastIndex = 0;
  for (let m = GLOBAL.exec(s); m !== null; m = GLOBAL.exec(s)) n++;
  return n;
}
function testSticky(s) { STICKY.lastIndex = 1; return STICKY.test(s); }
function testUnicode(s) { return /[?&]lang=\u{65}n/u.test(s); }
function testDynamic(s) { return DYNAMIC.test(s); }
function allFlags(s) { return /q/dgimsy.test(s); }
function matchPlain(s) { return s.match(/[?&]admin=([^&]*)/) !== null; }
function matchGlobal(s) { return (s.match(/[?&](guest\d)=/g) || []).length; }
function matchAll(s) { return [...s.matchAll(/(guest\d)=/g)].length; }
function matchAllFrom(s) { return Array.from(s.matchAll(/(guest\d)=/g)).length; }
function searchRegExp(s) { return s.search(/[?&]admin=/); }
function replaceOnce(s) { return s.replace(/[?&]admin=[^&]*/, ""); }
function replaceGlobal(s) { return s.replace(/guest\d=[^&]*/g, ""); }
function replaceSticky(s) {
  const sticky = /debug=/y;
  sticky.lastIndex = 1;
  return s.replace(sticky, "x");
}
function replaceAllRegExp(s) { return s.replaceAll(/guest\d=[^&]*/g, ""); }
function splitRegExp(s) { return s.split(/[&;]/).length; }
function splitSlow(s) { return s.split(/&/, "9").length; }
function symbolReplace(s) { return /admin=/[Symbol.replace](s, "x"); }
function viaReflect(s) {
  return Reflect.apply(RegExp.prototype.test, /admin=/, [s]);
}
function filterTest(s) { return [s].filter(RegExp.prototype.test, /admin/).length; }

function methodTest() {
  assertPerCall(records(testIgnoreCase, INPUT),
                [["test", "[?&]ADMIN=", "i", true]], "test with i");
  assertPerCall(records(execPlain, INPUT),
                [["exec", "[?&]lang=([^&]*)", "", true]], "exec");
  // The page drives the exec loop, so its last miss is recorded.
  assertPerCall(records(execGlobal, INPUT),
                [["exec", "([^?&=]+)=([^&]*)", "g", true],
                 ["exec", "([^?&=]+)=([^&]*)", "g", true],
                 ["exec", "([^?&=]+)=([^&]*)", "g", true],
                 ["exec", "([^?&=]+)=([^&]*)", "g", true],
                 ["exec", "([^?&=]+)=([^&]*)", "g", true],
                 ["exec", "([^?&=]+)=([^&]*)", "g", true],
                 ["exec", "([^?&=]+)=([^&]*)", "g", false]], "exec loop");
  assertPerCall(records(testSticky, INPUT),
                [["test", "debug=", "y", true]], "sticky at 1");
  assertPerCall(records(testUnicode, INPUT),
                [["test", "[?&]lang=\\u{65}n", "u", true]],
                "the source keeps its escape");
  assertPerCall(records(testDynamic, INPUT),
                [["test", "[?&]trace=", "i", false]], "dynamic RegExp");
  assertPerCall(records(allFlags, INPUT),
                [["test", "q", "dgimsy", false]], "flags in order");
}

function stringMethodTest() {
  assertPerCall(records(matchPlain, INPUT),
                [["match", "[?&]admin=([^&]*)", "", true]], "match");
  // The engine drives global loops, so their last miss is not recorded.
  assertPerCall(records(matchGlobal, INPUT),
                [["match", "[?&](guest\\d)=", "g", true],
                 ["match", "[?&](guest\\d)=", "g", true]], "global match");
  assertPerCall(records(matchAll, INPUT),
                [["matchAll", "(guest\\d)=", "g", true],
                 ["matchAll", "(guest\\d)=", "g", true]], "matchAll");
  assertPerCall(records(matchAllFrom, INPUT),
                [["matchAll", "(guest\\d)=", "g", true],
                 ["matchAll", "(guest\\d)=", "g", true]],
                "matchAll through Array.from");
  assertPerCall(records(searchRegExp, INPUT),
                [["search", "[?&]admin=", "", true]], "search");
  assertPerCall(records(replaceOnce, INPUT),
                [["replace", "[?&]admin=[^&]*", "", true]], "replace");
  assertPerCall(records(replaceGlobal, INPUT),
                [["replace", "guest\\d=[^&]*", "g", true],
                 ["replace", "guest\\d=[^&]*", "g", true]], "global replace");
  assertPerCall(records(replaceSticky, INPUT),
                [["replace", "debug=", "y", true]], "sticky replace");
  assertPerCall(records(replaceAllRegExp, INPUT),
                [["replaceAll", "guest\\d=[^&]*", "g", true],
                 ["replaceAll", "guest\\d=[^&]*", "g", true]], "replaceAll");
  assertPerCall(records(symbolReplace, INPUT),
                [["replace", "admin=", "", true]], "Symbol.replace");
  assertPerCall(records(viaReflect, INPUT),
                [["test", "admin=", "", true]], "Reflect.apply");
  assertPerCall(records(filterTest, INPUT),
                [["test", "admin", "", true]], "Array.prototype.filter");
}

function splitTest() {
  // The splitter's own last miss is not recorded.
  const hit = ["split", "[&;]", "", true];
  assertPerCall(records(splitRegExp, INPUT), [hit, hit, hit, hit, hit],
                "split");
  // A limit that is no number takes the slow path, which runs a sticky copy
  // at every position and records its miss at position 0.
  const slowHit = ["split", "&", "y", true];
  assertPerCall(records(splitSlow, INPUT),
                [["split", "&", "y", false],
                 slowHit, slowHit, slowHit, slowHit, slowHit],
                "split on the slow path");
}

function silentTest() {
  function pastTheEnd(s) {
    const re = /admin/g;
    re.lastIndex = s.length + 1;
    return re.test(s);
  }
  assertPerCall(records(pastTheEnd, INPUT), [], "lastIndex past the end");
  assertPerCall(records(testIgnoreCase, String.tainted("?admin=1",
                                                       "document.cookie")),
                [], "cookie");
  assertPerCall(records(testIgnoreCase, "?admin=1"), [], "untainted");
  function trimmed(s) { return s.trimStart(); }
  assertPerCall(records(trimmed, INPUT), [], "no RegExp");
}

// Code and RegExp stubs warmed with the pref off record nothing, and record
// once the pref is turned on.
function prefTest() {
  function testOff(s) { return /[?&]admin=/.test(s); }
  function execOff(s) { return /[?&]lang=([^&]*)/.exec(s) !== null; }
  function matchOff(s) { return s.match(/[?&]admin=([^&]*)/) !== null; }
  function searchOff(s) { return s.search(/[?&]admin=/); }
  setInputComparisonsEnabled(false);
  assertPerCall(records(testOff, INPUT), [], "test, pref off");
  assertPerCall(records(execOff, INPUT), [], "exec, pref off");
  assertPerCall(records(matchOff, INPUT), [], "match, pref off");
  assertPerCall(records(searchOff, INPUT), [], "search, pref off");
  setInputComparisonsEnabled(true);
  assertPerCall(records(testOff, INPUT), [["test", "[?&]admin=", "", true]],
                "test, pref on again");
  assertPerCall(records(execOff, INPUT),
                [["exec", "[?&]lang=([^&]*)", "", true]],
                "exec, pref on again");
  assertPerCall(records(matchOff, INPUT),
                [["match", "[?&]admin=([^&]*)", "", true]],
                "match, pref on again");
  assertPerCall(records(searchOff, INPUT),
                [["search", "[?&]admin=", "", true]], "search, pref on again");
}

if (typeof setInputComparisonsEnabled === "function") {
  setInputComparisonsEnabled(true);
  try {
    methodTest();
    stringMethodTest();
    splitTest();
    silentTest();
    prefTest();
  } finally {
    setInputRecording(false);
    setInputComparisonsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
