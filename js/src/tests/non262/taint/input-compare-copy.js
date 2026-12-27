/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The key and the excerpt of a comparison record are copied from ropes of
// any depth: the first 257 units of the needle without flattening it, and 129 of
// the input, from its start or from shortly before its first tainted character.

function attacker(value) {
  return String.tainted(value, "location.search");
}

function recordOf(run) {
  setInputRecording(true);
  try {
    run();
    const records = drainInputRecords().filter(r => r.kind === "compare");
    assertEq(records.length, 1, JSON.stringify(records));
    return records[0];
  } finally {
    setInputRecording(false);
  }
}

function equal(a, b) { return a === b; }

function longNeedleTest() {
  const needle = "n".repeat(300);
  const record = recordOf(() => equal(attacker("short"), needle));
  assertEq(record.key, needle.slice(0, 257));
  assertEq(record.value, "short");
}

function deepRopeTest() {
  // Left-leaning: each concatenation adds one unit on the right. The
  // expected strings are built apart, since reading a rope's characters
  // would flatten it.
  const leftChars = ["a"];
  let left = "a";
  for (let i = 1; i < 300; i++) {
    const c = String.fromCharCode(97 + (i % 26));
    leftChars.push(c);
    left = left + c;
  }
  // Right-leaning: each concatenation adds one unit on the left.
  const rightChars = ["z"];
  let right = "z";
  for (let i = 1; i < 300; i++) {
    const c = String.fromCharCode(97 + (i % 26));
    rightChars.unshift(c);
    right = c + right;
  }
  const flatLeft = leftChars.join("");
  const flatRight = rightChars.join("");
  const leftRecord = recordOf(() => equal(attacker("x"), left));
  assertEq(leftRecord.key, flatLeft.slice(0, 257));
  const rightRecord = recordOf(() => equal(attacker("x"), right));
  assertEq(rightRecord.key, flatRight.slice(0, 257));

  const inputChars = ["q"];
  let input = attacker("q");
  for (let i = 0; i < 200; i++) {
    inputChars.push(String(i % 10));
    input = input + attacker(String(i % 10));
  }
  const flatInput = inputChars.join("");
  const inputRecord = recordOf(() => equal(input, "needle"));
  assertEq(inputRecord.key, "needle");
  assertEq(inputRecord.value, flatInput.slice(0, 129));
}

function twoByteTest() {
  const needle = "\u20ac".repeat(10) + "x";
  const record = recordOf(() => equal(attacker("ab"), needle));
  assertEq(record.key, needle);
  const input = attacker("\u00e9t\u00e9\u20ac");
  const inputRecord = recordOf(() => equal(input, "y"));
  assertEq(inputRecord.value, "\u00e9t\u00e9\u20ac");
}

function excerptTest() {
  const text = "0123456789".repeat(30);
  // Where the input begins, and where the excerpt does.
  for (const [at, begin] of [[0, 0], [63, 0], [64, 32], [200, 168], [300, 268]]) {
    const {value, valueBegin} =
      recordOf(() => equal(text.slice(0, at) + attacker("<x>") + text, "y"));
    const whole = text.slice(0, at) + "<x>" + text;
    assertEq(valueBegin, begin, `an input at ${at}`);
    assertEq(value, whole.slice(begin, begin + 129), `an input at ${at}`);
    assertEq(value.includes("<x>"), true, `an input at ${at} is visible`);
  }
  const end = recordOf(() => equal(text + attacker("<x>"), "y"));
  assertEq(end.value, text.slice(268) + "<x>", "an input at the end");

  // Taint that is no input does not count.
  const other = String.tainted("z", "element.attribute");
  const mixed = recordOf(() => equal(other + text + attacker("<x>"), "y"));
  assertEq(mixed.value, text.slice(268) + "<x>", "behind another taint");

  // The other one of two inputs has the same excerpt, whatever its source is.
  const stored = String.tainted("<x>", "localStorage.getItem");
  const two = recordOf(() => equal(attacker("y"), text + stored));
  assertEq(two.key, null);
  assertEq(two.otherValue, text.slice(268) + "<x>", "another input");
  assertEq(two.otherValueBegin, 268);

  // A pair of surrogates stays whole.
  const wide = "\ud83d\ude00".repeat(40);
  const odd = recordOf(() => equal("a" + wide + attacker("<x>"), "y"));
  assertEq(odd.valueBegin % 2, 1);
  assertEq(odd.value, wide.slice(-32) + "<x>");
  const even = recordOf(() => equal(wide + "a" + attacker("<x>"), "y"));
  assertEq(even.valueBegin, 48);
  assertEq(even.value, wide.slice(48) + "a<x>");
}

if (typeof setInputComparisonsEnabled === "function") {
  setInputComparisonsEnabled(true);
  try {
    longNeedleTest();
    deepRopeTest();
    twoByteTest();
    excerptTest();
  } finally {
    setInputRecording(false);
    setInputComparisonsEnabled(false);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
