/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Array.prototype.includes, indexOf and lastIndexOf record each string pair
// they compare when one side carries an attacker source, in every tier, in
// the order and up to the element the search stops at. Run this under every
// tier configuration: jstests.py --jitflags=all non262/taint

const WARMUP = 1000;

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

// Each call makes the listed records, in this order, at one site.
function assertPerCall(recs, operation, expected, name) {
  assertEq(recs.length, WARMUP * expected.length,
           name + ": " + JSON.stringify(recs.slice(0, 4)));
  if (recs.length === 0) {
    return;
  }
  const site = siteOf(recs[0]);
  for (let i = 0; i < recs.length; i++) {
    const r = recs[i];
    const [key, present] = expected[i % expected.length];
    assertEq(r.source, "Array", name);
    assertEq(r.operation, operation, name);
    assertEq(r.key, key, name + " record " + i);
    assertEq(r.present, present, name + " record " + i);
    assertEq(siteOf(r), site, name + " site of tier " + r.tier);
  }
}

const NAV = ["back", "next"];
function navIncludes(k) { return NAV.includes(k); }
function navIndex(k) { return NAV.indexOf(k); }
function navLastIndex(k) { return NAV.lastIndexOf(k); }
function navFrom(k) { return NAV.indexOf(k, 1); }
function pairIncludes(list) { return list.includes("beta=1"); }
function pairIndex(list) { return list.indexOf("canary=1"); }
function pairLastIndex(list) { return list.lastIndexOf("legacy=1"); }

function constantArrayTest() {
  assertPerCall(records(navIncludes, attacker("next")), "includes",
                [["back", false], ["next", true]], "includes hit");
  assertPerCall(records(navIncludes, attacker("fxdecoy")), "includes",
                [["back", false], ["next", false]], "includes miss");
  assertPerCall(records(navIndex, attacker("back")), "indexOf",
                [["back", true]], "indexOf stops at the hit");
  assertPerCall(records(navLastIndex, attacker("back")), "lastIndexOf",
                [["next", false], ["back", true]], "lastIndexOf backwards");
  assertPerCall(records(navFrom, attacker("fxdecoy")), "indexOf",
                [["next", false]], "fromIndex");
}

function taintedArrayTest() {
  const pairs = attacker("a=1&beta=1&legacy=1").split("&");
  assertPerCall(records(pairIncludes, pairs), "includes",
                [["beta=1", false], ["beta=1", true]], "tainted elements");
  assertPerCall(records(pairIndex, pairs), "indexOf",
                [["canary=1", false]], "one miss per search");
  assertPerCall(records(pairLastIndex, pairs), "lastIndexOf",
                [["legacy=1", true]], "lastIndexOf hit first");
}

function holesTest() {
  const holes = ["back", , "next"];
  assertPerCall(records(k => holes.includes(k), attacker("next")), "includes",
                [["back", false], ["next", true]], "holes");
  const trailing = ["back"];
  trailing.length = 5;
  assertPerCall(records(k => trailing.indexOf(k, 3), attacker("back")),
                "indexOf", [], "start past the initialized length");
  const mixed = [1, "back", null, "next"];
  assertPerCall(records(k => mixed.indexOf(k), attacker("next")), "indexOf",
                [["1", false], ["back", false], ["next", true]],
                "a number element is a needle, null is skipped");
}

function slowPathTest() {
  const proxy = new Proxy(["back", "next"], {});
  assertPerCall(records(k => proxy.includes(k), attacker("next")), "includes",
                [["back", false], ["next", true]], "proxy includes");
  assertPerCall(records(k => proxy.lastIndexOf(k), attacker("fxdecoy")),
                "lastIndexOf", [["next", false], ["back", false]],
                "proxy lastIndexOf");
  const arrayLike = {length: 2, 0: "back", 1: "next"};
  assertPerCall(records(k => Array.prototype.indexOf.call(arrayLike, k),
                        attacker("next")),
                "indexOf", [["back", false], ["next", true]], "array-like");
}

// The searched item is the input of the record, and the element the other one,
// which is no key because no text of the page is compared.
function twoInputsTest() {
  const inputs = ["back", "next", "last"].map(attacker);
  const recs = records(k => inputs.includes(k), attacker("next"));
  assertPerCall(recs, "includes", [[null, false], [null, true]], "two inputs");
  for (let i = 0; i < recs.length; i++) {
    assertEq(recs[i].value, "next", "the searched item");
    assertEq(recs[i].otherValue, inputs[i % 2], "the element");
    assertEq(String(recs[i].otherSources), "location.search", "its source");
  }
}

function silentTest() {
  assertPerCall(records(navIncludes, "next"), "includes", [], "untainted");
  assertPerCall(records(navIncludes, String.tainted("next", "document.cookie")),
                "includes", [], "cookie");
  assertPerCall(records(k => [1, 2].includes(k), 1), "includes", [],
                "numbers");
}

if (typeof setInputComparisonsEnabled === "function") {
  setInputComparisonsEnabled(true);
  try {
    constantArrayTest();
    taintedArrayTest();
    holesTest();
    slowPathTest();
    twoInputsTest();
    silentTest();
  } finally {
    setInputRecording(false);
    setInputComparisonsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
