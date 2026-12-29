// |reftest| skip-if(!xulRuntime.shell) -- needs setInputRecording, and stubs the window that reports go to
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Foxhound: MessageEvent.origin is a compare-only source. A string carrying
// it is an input of compare records, which list it in their sources, or the
// needle of an attacker string. Sink reports leave its ranges out. Run this
// under every tier configuration: jstests.py --jitflags=all non262/taint

const WARMUP = 3000;
const TOKEN = "fxk2c9q4m7w1z8a3b6d0e5g2h4j7n9p1";

function origin(value = "https://evil.example") {
  return String.tainted(value, "MessageEvent.origin");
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

function assertRecords(records, expected, name) {
  assertEq(records.length, WARMUP * expected.length,
           name + ": " + JSON.stringify(records.slice(0, 2)));
  for (let i = 0; i < expected.length; i++) {
    const r = records[i];
    assertEq(r.source, expected[i].source, name);
    assertEq(r.operation, expected[i].operation, name);
    assertEq(r.key, expected[i].key, name);
    assertEq(r.present, expected[i].present, name);
    assertEq(r.value, expected[i].value ?? "https://evil.example", name);
    assertEq(JSON.stringify(r.taintSources),
             JSON.stringify(expected[i].sources ?? ["MessageEvent.origin"]),
             name + " sources");
    assertEq(r.otherValue, expected[i].other, name + " other input");
    assertEq(JSON.stringify(r.otherSources),
             JSON.stringify(expected[i].otherSources), name + " its sources");
  }
}

function assertSilent(records, name) {
  assertEq(records.length, 0, name + ": " + JSON.stringify(records.slice(0, 2)));
}

function isTrusted(o) { return o === "https://trusted.example"; }
function isNotTrusted(o) { return o !== "https://trusted.example"; }
function looseTrusted(o) { return o == "https://trusted.example"; }
function isNull(o) { return o === "null"; }
function allowed(o) { return ["https://a.example", "https://b.example"].includes(o); }
function allowedIndex(o) { return ["https://a.example"].indexOf(o) !== -1; }
function suffix(o) { return o.endsWith(".trusted.example"); }
function pattern(o) { return /^https:\/\/(.+\.)?trusted\.example$/.test(o); }
function lowered(o) { return o.toLowerCase() === "https://trusted.example"; }
function host(o) { return o.slice(8) === "trusted.example"; }
function split(o) { return o.split("//")[1] === "trusted.example"; }
function equal(a, b) { return a === b; }

function originChecks() {
  assertRecords(warm(isTrusted, origin()),
                [{source: "string", operation: "StrictEq",
                  key: "https://trusted.example", present: false}], "===");
  assertRecords(warm(isNotTrusted, origin()),
                [{source: "string", operation: "StrictNe",
                  key: "https://trusted.example", present: false}], "!==");
  assertRecords(warm(looseTrusted, origin()),
                [{source: "string", operation: "Eq",
                  key: "https://trusted.example", present: false}], "==");
  assertRecords(warm(isNull, origin("null")),
                [{source: "string", operation: "StrictEq", key: "null",
                  present: true, value: "null"}], "\"null\"");
  assertRecords(warm(allowed, origin()),
                [{source: "Array", operation: "includes",
                  key: "https://a.example", present: false},
                 {source: "Array", operation: "includes",
                  key: "https://b.example", present: false}], "includes");
  assertRecords(warm(allowedIndex, origin()),
                [{source: "Array", operation: "indexOf",
                  key: "https://a.example", present: false}], "indexOf");
  assertRecords(warm(suffix, origin()),
                [{source: "string", operation: "endsWith",
                  key: ".trusted.example", present: false}], "endsWith");
  assertRecords(warm(pattern, origin()),
                [{source: "RegExp", operation: "test",
                  key: "^https:\\/\\/(.+\\.)?trusted\\.example$",
                  present: false}], "RegExp");
}

// The compare-only bit survives every operation that extends the flow.
function derivedOrigins() {
  assertRecords(warm(lowered, origin()),
                [{source: "string", operation: "StrictEq",
                  key: "https://trusted.example", present: false}],
                "toLowerCase");
  assertRecords(warm(host, origin()),
                [{source: "string", operation: "StrictEq",
                  key: "trusted.example", present: false,
                  value: "evil.example"}], "slice");
  const records = warm(split, origin());
  assertEq(records.filter(r => r.key === "trusted.example").length, WARMUP,
           "split element: " + JSON.stringify(records.slice(0, 2)));
}

function cookie(value = "https://evil.example") {
  return String.tainted(value, "document.cookie");
}

function parentCheck(o, parent) { return o !== parent; }
function dataOrigin(data, o) { return data === o; }
function hrefOrigin(href, o) { return href.split("/").slice(0, 3).join("/") === o; }
function searchFor(haystack, needle) { return haystack.includes(needle); }
function arrayHas(array, element) { return array.includes(element); }
function arrayIndex(array, element) { return array.indexOf(element); }

// An origin is the input against what the page stored, and the text of a cookie
// stays out of the record.
function storedOrigins() {
  const stored = (value = "https://evil.example") =>
    String.tainted(value, "localStorage.getItem");
  const equalCookie = {source: "string", operation: "StrictEq", key: null,
                       present: true, otherSources: ["document.cookie"]};
  assertRecords(warm(equal, origin(), cookie()), [equalCookie], "origin and cookie");
  assertRecords(warm(equal, cookie(), origin()), [equalCookie], "cookie and origin");
  assertRecords(warm(equal, stored(), origin()),
                [{...equalCookie, other: "https://evil.example",
                  otherSources: ["localStorage.getItem"]}], "storage and origin");
  assertRecords(warm(searchFor, origin(), cookie(".example")),
                [{...equalCookie, operation: "includes"}], "origin.includes(cookie)");
  for (const [array, element] of [[[cookie()], origin()], [[origin()], cookie()]]) {
    assertRecords(warm(arrayHas, array, element),
                  [{...equalCookie, source: "Array", operation: "includes"}],
                  "a cookie and an origin in an array");
  }
  assertRecords(warm(equal, origin(), origin("https://b.example")),
                [{source: "string", operation: "StrictEq",
                  key: null, other: "https://b.example", present: false,
                  otherSources: ["MessageEvent.origin"]}], "two origins");
  assertSilent(warm(searchFor, cookie(), origin()), "cookie.includes(origin)");
}

// The origin is the needle of an attacker input, and stays its key.
function originAsNeedle() {
  const otherSources = ["MessageEvent.origin"];
  const parent = String.tainted("https://parent.example", "location.search");
  assertRecords(warm(parentCheck, origin(), parent),
                [{source: "string", operation: "StrictNe",
                  key: "https://evil.example", present: false,
                  value: "https://parent.example",
                  sources: ["location.search"], otherSources}], "params.get(parentOrigin)");

  const data = String.tainted("https://evil.example", "MessageEvent");
  assertRecords(warm(dataOrigin, data, origin()),
                [{source: "string", operation: "StrictEq",
                  key: "https://evil.example", present: true,
                  sources: ["MessageEvent"], otherSources}], "e.data.origin === e.origin");

  const href = String.tainted("https://site.example/a/b", "location.href");
  const hrefRecords = warm(hrefOrigin, href, origin());
  const keyed = hrefRecords.filter(r => r.key === "https://evil.example");
  assertEq(keyed.length, WARMUP, "location.href origin: " +
           JSON.stringify(hrefRecords.slice(0, 3)));
  assertEq(keyed[0].value, "https://site.example");
  assertEq(JSON.stringify(keyed[0].taintSources), '["location.href"]');

  assertRecords(warm(searchFor, parent, origin()),
                [{source: "string", operation: "includes",
                  key: "https://evil.example", present: false,
                  value: "https://parent.example",
                  sources: ["location.search"], otherSources}], "params.includes(origin)");
  assertRecords(warm(arrayHas, [parent], origin()),
                [{source: "Array", operation: "includes",
                  key: "https://evil.example", present: false,
                  value: "https://parent.example",
                  sources: ["location.search"], otherSources}], "[param].includes(origin)");

  // One miss tells as much as many when the origin is the needle.
  const other = String.tainted("https://other.example", "location.search");
  assertRecords(warm(arrayHas, [parent, other], origin()),
                [{source: "Array", operation: "includes",
                  key: "https://evil.example", present: false,
                  value: "https://parent.example",
                  sources: ["location.search"], otherSources}], "[params].includes(origin)");

  // A miss with the origin as the input does not hide a later pair whose
  // needle is the origin.
  assertRecords(warm(arrayHas, ["https://a.example", parent], origin()),
                [{source: "Array", operation: "includes",
                  key: "https://a.example", present: false},
                 {source: "Array", operation: "includes",
                  key: "https://evil.example", present: false,
                  value: "https://parent.example",
                  sources: ["location.search"], otherSources}],
                "[literal, param].includes(origin)");
}

// Array searches for a literal over origins take the element pre-scan.
function arrayOfOrigins() {
  assertRecords(warm(arrayHas, [origin(), "x"], "https://trusted.example"),
                [{source: "Array", operation: "includes",
                  key: "https://trusted.example", present: false}],
                "[origin].includes(literal)");
  assertRecords(warm(arrayIndex, [origin(), "x"], "https://trusted.example"),
                [{source: "Array", operation: "indexOf",
                  key: "https://trusted.example", present: false}],
                "[origin].indexOf(literal)");
}

// A range with both a compare-only and an attacker source is an input as an
// attacker string, with both sources.
function bothSources() {
  const both = String.tainted(origin(), "MessageEvent");
  const records = warm(isTrusted, both);
  assertEq(records.length, WARMUP);
  assertEq(JSON.stringify(records[0].taintSources),
           '["MessageEvent","MessageEvent.origin"]');
}

// String's lazy initialization defines foxhound_sink on a new global.
const STUBS = `
  void String.prototype;
  var captured = [];
  var window = globalThis;
  var parent = globalThis;
  var location = {protocol: "http:", href: "http://test/"};
  var document = {
    referrer: "",
    createEvent() {
      return {initCustomEvent(type, bubbles, cancelable, info) { this.info = info; }};
    },
  };
  globalThis.dispatchEvent = e => captured.push(e.info);
`;
eval(STUBS);

function reportOf(str, sink = "innerHTML") {
  captured.length = 0;
  foxhound_sink(str, sink);
  assertEq(captured.length <= 1, true, "at most one report");
  return captured[0];
}

function sourcesOf(info) {
  return info.str.taint.map(range => range.flow[range.flow.length - 1].operation);
}

function noSinkNoise() {
  const o = origin();
  assertEq(reportOf(o), undefined, "an origin alone reports nothing");
  assertEq(reportOf(o + "/x", "iframe.src"), undefined, "nor an origin URL");
  assertEq(reportOf(o.toLowerCase()), undefined, "nor a derived origin");
  assertEq(o.taint.length, 1, "the page's string keeps its taint");
  assertEq(o.taint[0].flow.some(op => op.operation === "innerHTML"), false,
           "and gets no sink step");
  assertRecords(warm(isTrusted, o),
                [{source: "string", operation: "StrictEq",
                  key: "https://trusted.example", present: false}],
                "a reported origin still records");

  const data = String.tainted("<b>data</b>", "MessageEvent");
  const info = reportOf(o + data);
  assertEq(JSON.stringify(sourcesOf(info)), '["MessageEvent"]',
           "only the data ranges are reported");
  assertEq(info.str.taint[0].begin, o.length);

  const both = String.tainted(origin(), "MessageEvent");
  assertEq(JSON.stringify(sourcesOf(reportOf(both))),
           '["MessageEvent.origin"]',
           "a range that also carries an attacker source stays");

  if (typeof oomTest === "function") {
    oomTest(() => {
      captured.length = 0;
      foxhound_sink(o + data, "innerHTML");
    });
  }

  setTaintCanaryFallback(true);
  const withToken = reportOf(o + "#" + TOKEN, "location.href");
  setTaintCanaryFallback(false);
  assertEq(withToken.str.taint.length, 1, "only the canary range is left");
  const canary = withToken.str.taint[0].flow.find(op => op.operation === "canary");
  assertEq(canary.arguments[0], TOKEN);
  assertEq(canary.arguments[1], "untainted");
}

// The code that eval compiles has the step of the sink, with the origin too. The
// page's own string has not.
function evalStepInTheCode() {
  captured.length = 0;
  const code = origin("var fxOriginEval = 'o';") + String.tainted("var fxInputEval = 'i';", "MessageEvent");
  eval(code);
  assertEq(captured.length, 1);
  assertEq(JSON.stringify(sourcesOf(captured[0])), '["MessageEvent"]');
  const hasStep = text => text.taint.map(range => range.flow.some(op => op.operation === "eval")).join();
  assertEq(hasStep(fxOriginEval), "true", "the literal of the origin");
  assertEq(hasStep(fxInputEval), "true", "the literal of the input");
  assertEq(hasStep(code), "false,false", "the page's own string");
}

function sourceOff() {
  // The source pref lives in the browser. The shell marks whatever name a
  // test gives, so only the table lookup is checked here: a name that only
  // shares a prefix is no compare-only source.
  const prefix = String.tainted("https://evil.example", "MessageEvent.origin2");
  assertSilent(warm(isTrusted, prefix), "a longer name");
}

if (typeof setInputComparisonsEnabled === "function") {
  setInputComparisonsEnabled(true);
  try {
    originChecks();
    derivedOrigins();
    storedOrigins();
    originAsNeedle();
    arrayOfOrigins();
    bothSources();
    noSinkNoise();
    evalStepInTheCode();
    sourceOff();
  } finally {
    setInputRecording(false);
    setInputComparisonsEnabled(false);
  }
}

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
