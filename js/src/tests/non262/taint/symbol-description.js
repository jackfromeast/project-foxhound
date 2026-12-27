/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The text that a symbol is made with keeps its taint in the description.

const marked = text => text.taint.map(({begin, end, flow}) =>
  `${begin}-${end} ${flow.at(-1).operation}`).join(", ");

const query = String.tainted("chosen", "location.search");

function descriptions() {
  const symbol = Symbol(query);
  assertEq(symbol.description, "chosen");
  assertEq(marked(symbol.description), "0-6 location.search");
  assertEq(marked(Object(symbol).description), "0-6 location.search");
  assertEq(marked(symbol.toString()), "7-13 location.search");
  assertEq(marked(String(symbol)), "7-13 location.search");
  assertEq(marked(Symbol("own " + query + "!").description),
           "4-10 location.search");
  assertEq(marked(Symbol(query[0]).description), "0-1 location.search");

  // The same text of the page, and symbols without a text.
  assertEq(marked(Symbol("chosen").description), "");
  assertEq(marked(symbol.description + "chosen"), "0-6 location.search");
  assertEq("chosen".taint.length, 0);
  assertEq(Symbol().description, undefined);
  assertEq(Symbol("").description, "");
  assertEq(Symbol.iterator.description.taint.length, 0);

  // Whoever asks for a shared symbol gets the same one, so its text tells
  // nothing of who made it.
  assertEq(Symbol.for(query), Symbol.for("chosen"));
  assertEq(Symbol.for(query).description.taint.length, 0);
  assertEq(Symbol.keyFor(Symbol.for(query)).taint.length, 0);
}

// The taint stays as long as the symbol, and another symbol at the place of one
// that was freed has none of it.
function garbage() {
  const kept = Array.from({length: 50}, () => Symbol(query));
  for (let round = 0; round < 3; round++) {
    for (let i = 0; i < 500; i++) {
      Symbol(query);
    }
    if (typeof gc === "function") {
      gc();
    }
    const others = Array.from({length: 500}, () => Symbol("own"));
    assertEq(others.some(symbol => symbol.description.taint.length), false);
    assertEq(kept.every(symbol =>
      marked(symbol.description) === "0-6 location.search"), true);
  }
}

function hotCode() {
  const symbols = [Symbol("own"), Symbol(query)];
  let marks = 0;
  for (let i = 0; i < 3000; i++) {
    marks += symbols[i & 1].description.taint.length;
  }
  assertEq(marks, 1500);
}

descriptions();
garbage();
hotCode();

if (typeof reportCompare === "function")
  reportCompare(true, true);
