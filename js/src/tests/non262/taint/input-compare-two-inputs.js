/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A comparison of two inputs makes a record without a key, since a key is a text
// of the page. One of them is its input, by a fixed rule, and otherValue and
// otherSources are of the other one. The origin of a message is a key all the
// same. Run this under every tier configuration:
// jstests.py --jitflags=all non262/taint

const WARMUP = 3000;

const message = text => String.tainted(text, "MessageEvent");
const address = text => String.tainted(text, "location.search");
const written = text => String.tainted(text, "server.reflection");
const origin = text => String.tainted(text, "MessageEvent.origin");
const stored = text => String.tainted(text, "localStorage.getItem");
const cookie = text => String.tainted(text, "document.cookie");

function equal(a, b) { return a === b; }
function notEqual(a, b) { return a !== b; }
function same(a, b) { return Object.is(a, b); }
function includes(a, b) { return a.includes(b); }
function startsWith(a, b) { return a.startsWith(b); }
function arrayIncludes(a, b) { return a.includes(b); }

// The records of each call of a warm function, all of them the same.
function recordsOf(fn, ...args) {
  setInputRecording(true);
  for (let i = 0; i < WARMUP; i++) {
    fn(...args);
  }
  const records = drainInputRecords().filter(r => r.kind === "compare");
  setInputRecording(false);
  const texts = records.map(r => {
    const ofOrigin = sources => String(sources) === "MessageEvent.origin";
    const hasKey = !("otherSources" in r) ||
                   (ofOrigin(r.otherSources) && !ofOrigin(r.taintSources));
    assertEq(r.key !== null, hasKey, "a key or another input");
    assertEq("otherValue" in r && hasKey, false, "and not both");
    return [r.operation, r.value, r.present ? "is" : "is not",
            hasKey ? r.key : r.otherValue,
            `${r.taintSources}|${r.otherSources}`].join(" ");
  });
  const perCall = texts.length / WARMUP;
  for (let i = 0; i < texts.length; i++) {
    assertEq(texts[i], texts[i % perCall]);
  }
  return texts.slice(0, perCall).join();
}

// The higher one is the input, on whichever side it stands.
function ruleTest() {
  const order = [
    [message("a"), "MessageEvent"],
    [address("b"), "location.search"],
    [written("c"), "server.reflection"],
    [origin("d"), "MessageEvent.origin"],
    [stored("e"), "localStorage.getItem"],
  ];
  for (let i = 0; i < order.length; i++) {
    for (let j = i + 1; j < order.length; j++) {
      const [[input, source], [needle, needleSource]] = [order[i], order[j]];
      const expected = `StrictEq ${input} is not ${needle} ${source}|${needleSource}`;
      assertEq(recordsOf(equal, input, needle), expected);
      assertEq(recordsOf(equal, needle, input), expected);
    }
  }
  assertEq(recordsOf(equal, message("a"), message("b")),
           "StrictEq a is not b MessageEvent|MessageEvent", "the left one of two");
  assertEq(recordsOf(equal, message("ab"), message("ab")),
           "StrictEq ab is ab MessageEvent|MessageEvent", "with the same text");
}

function operationsTest() {
  const id = "7-widget-large";
  assertEq(recordsOf(equal, message(id), address("7") + "-widget-large"),
           `StrictEq ${id} is ${id} MessageEvent|location.search`, "part of the needle");
  assertEq(recordsOf(notEqual, address("a"), stored("b")),
           "StrictNe a is not b location.search|localStorage.getItem");
  assertEq(recordsOf(same, address("a"), stored("b")),
           "Object.is a is not b location.search|localStorage.getItem");
  // The searched text is the input, whatever the needle is.
  assertEq(recordsOf(includes, address("abc"), message("bc")),
           "includes abc is bc location.search|MessageEvent");
  assertEq(recordsOf(startsWith, origin("https://a"), address("https:")),
           "startsWith https://a is https: MessageEvent.origin|location.search");
  // The searched item is the input when no element is a higher one.
  const list = [address("a"), "b", address("c")];
  assertEq(recordsOf(arrayIncludes, list, message("c")),
           ["includes c is not a MessageEvent|location.search",
            "includes c is not b MessageEvent|undefined",
            "includes c is c MessageEvent|location.search"].join());
  assertEq(recordsOf(arrayIncludes, list, address("d")).split(",").length, 3,
           "every element is a needle of an equal one");
  assertEq(recordsOf(arrayIncludes, [message("a"), message("b")], address("c")),
           "includes a is not c MessageEvent|location.search",
           "one miss tells as much as many");
}

function cookieTest() {
  assertEq(recordsOf(equal, address("a"), cookie("s3cret")),
           "StrictEq a is not  location.search|document.cookie", "no text of a cookie");
  assertEq(recordsOf(equal, address("a"), "x" + cookie("s3cret")),
           "StrictEq a is not  location.search|document.cookie", "nor of a part");
}

function silentTest() {
  const text = address("a");
  assertEq(recordsOf(equal, text, text), "", "a text with itself");
  assertEq(recordsOf(equal, stored("a"), stored("b")), "", "two stored values");
  assertEq(recordsOf(equal, stored("a"), cookie("b")), "", "a stored value and a cookie");
  assertEq(recordsOf(equal, cookie("a"), cookie("b")), "", "two cookies");
  assertEq(recordsOf(includes, stored("abc"), address("b")), "", "a search in a stored value");
  assertEq(recordsOf(equal, address("a").slice(1), message("b")), "", "an empty text");
}

if (typeof setInputComparisonsEnabled === "function") {
  setInputComparisonsEnabled(true);
  setInputCompareCookies(true);
  try {
    ruleTest();
    operationsTest();
    cookieTest();
    silentTest();
  } finally {
    setInputRecording(false);
    setInputCompareCookies(false);
    setInputComparisonsEnabled(false);
  }
}

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
