// |reftest| skip-if(!xulRuntime.shell)
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Foxhound: the nursery makes one string of two equal ones when it moves them. The
// texts of a clone are marked in place later, as the data of a message, so none of
// them may be one with a text of the page. Only a debug shell tells which cell a
// string is.

const address = text => /"address": "\(\w+\*\)(0x[0-9a-f]+)"/.exec(stringRepresentation(text))?.[1];

function sharedTexts(make, copyOf) {
  const own = Array.from({length: 200}, (_, i) => make(i));
  const copies = copyOf(own);
  minorgc();
  minorgc();
  minorgc();
  return own.filter((text, i) => address(text) === address(copies[i])).length;
}

if (typeof stringRepresentation === "function" && address("x")) {
  const clone = own => deserialize(serialize(own));
  for (const [name, make] of Object.entries({
    short: i => `text ${i}`,
    long: i => ["a longer text of the page, number", i].join(" "),
    wide: i => ["\u20ac", i].join(""),
  })) {
    assertEq(sharedTexts(make, clone), 0, `${name}: no text of a clone is one of the page`);
    assertEq(sharedTexts(make, own => own.map((_, i) => make(i))) > 0, true, `${name}: other equal texts are`);
  }
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
