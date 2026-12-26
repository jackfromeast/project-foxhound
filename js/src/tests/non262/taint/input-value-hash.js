// |reftest| skip-if(!xulRuntime.shell) -- needs setInputRecording
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A record has the start of a text and a hash of all of it, so that two texts
// with one start are told apart, however the engine stores them. Of a long
// text the hash takes the two ends and the length.

const START = "a".repeat(200);
const LONG = "a".repeat(5000);

const attacker = value => String.tainted(value, "location.search");

function hashesOf(kind, key, values, use) {
  setInputRecording(true);
  values.forEach(value => use(value));
  const records = drainInputRecords()
    .filter(r => r.kind === kind && r.key === key);
  setInputRecording(false);
  assertEq(records.length, values.length, kind);
  assertEq(new Set(records.map(r => r.value)).size, 1, kind);
  return records.map(r => r.valueHash);
}

function assertToldApart(kind, key, use) {
  const rope = attacker(START.slice(0, 150)) + attacker(START.slice(150) + "x");
  const texts = [START + "y", START + "\u6f22", LONG + "x", LONG + "y",
                 LONG + "ax"];
  const [x, again, joined, ...others] = hashesOf(kind, key,
      [attacker(START + "x"), attacker(START + "x"), rope,
       ...texts.map(attacker)], use);
  assertEq(x, again, kind);
  assertEq(x, joined, kind + ", a rope");
  assertEq(new Set([x, ...others]).size, 6, kind);
}

function comparedText() {
  assertToldApart("compare", "no", value => value === "no");
  assertToldApart("compare", "no", value => /no/.test(value));
}

const box = {text: ""};

function readProperty() {
  assertToldApart("property", "text", value => {
    box.text = value;
    return box.text;
  });
}

function thrownOn() {
  assertToldApart("throw", null, value => {
    try {
      JSON.parse(value);
    } catch {}
  });
}

setInputObjectsEnabled(true);
setInputComparisonsEnabled(true);
try {
  runTaintTest(comparedText);
  runTaintTest(readProperty);
  runTaintTest(thrownOn);
} finally {
  setInputComparisonsEnabled(false);
  setInputObjectsEnabled(false);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
