/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A text can be cut in the middle of a character with two surrogates, so a range
// can begin or end there. JSON.stringify keeps each range on its own characters,
// and those behind it too.

const UNITS = ["\ud83d", "\ude00", "a", "\n"];
const SOURCES = [null, "one", "two"];

/** The JSON text of |text| and the source of each of its characters, by one character at a time. */
function expected(text, sources) {
  let json = "";
  const marks = [];
  for (let i = 0; i < text.length; i++) {
    const isHalf = (text[i] === "\ud83d" && text[i + 1] === "\ude00") ||
                   (text[i] === "\ude00" && text[i - 1] === "\ud83d");
    const part = isHalf ? text[i] : JSON.stringify(text[i]).slice(1, -1);
    json += part;
    marks.push(...Array(part.length).fill(sources[i]));
  }
  return [`"${json}"`, [null, ...marks, null]];
}

function sourcesOf(text) {
  const sources = Array(text.length).fill(null);
  for (const {begin, end, flow} of text.taint) {
    sources.fill(flow.at(-1).operation, begin, end);
  }
  return sources;
}

for (let program = 0; program < (UNITS.length * SOURCES.length) ** 4; program++) {
  let text = "";
  const sources = [];
  for (let rest = program, i = 0; i < 4; i++) {
    const unit = UNITS[rest % UNITS.length];
    rest = Math.floor(rest / UNITS.length);
    const source = SOURCES[rest % SOURCES.length];
    rest = Math.floor(rest / SOURCES.length);
    text += source ? String.tainted(unit, source) : unit;
    sources.push(source);
  }
  const [json, marks] = expected(text, sources);
  const result = JSON.stringify(text);
  assertEq(result, json);
  assertEq(sourcesOf(result).join(), marks.join(), `${json} of ${sources}`);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
