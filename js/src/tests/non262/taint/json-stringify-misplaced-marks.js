// |reftest| skip-if(!xulRuntime.shell) -- needs setTaintRanges
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// An operation can leave a text with ranges that are no places in it. JSON.stringify
// then still writes the text as it is, and nothing outside of it.

for (const chars of ["abcdef", "a\"\n\\\u0001f", "\u4e00b\ud83d\ude00\ude00f"]) {
  const json = JSON.stringify(chars);
  for (const [name, text] of misplacedTaints(chars)) {
    const written = JSON.stringify(text);
    assertEq(written, json, name);
    let last = 0;
    for (const {begin, end} of written.taint) {
      assertEq(begin >= last && begin < end && end < json.length, true,
               `${name}: ${begin} to ${end} of ${json.length}`);
      last = end;
    }
    assertEq(JSON.stringify([text, {own: text}]), `[${json},{"own":${json}}]`, name);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
