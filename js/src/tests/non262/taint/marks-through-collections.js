// |reftest| skip-if(!xulRuntime.shell) -- needs minorgc
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A collection makes one string of two equal ones that have no taint, and puts
// the atom in the place of one that was the name of a property. Those that have
// some stay apart, each with its own, also as pieces of a longer text.

const LATIN1 = "abcdefghijklmnopqrstuvwxyz0123456789 and more of it";
const TEXTS = [LATIN1, LATIN1 + "\u4e00"];

const flat = text => (ensureLinearString(text), text);
const mark = (text, source) => String.tainted(text, source);

// How a text is made, and where its marks are.
const KINDS = {
  plain: text => [flat(text.slice(0, 20) + text.slice(20)), ""],
  begin: (text, source) => [flat(mark(text.slice(0, 20), source) + text.slice(20)), `0-20 ${source}`],
  end: (text, source) => [flat(text.slice(0, 20) + mark(text.slice(20), source)), `20-${text.length} ${source}`],
  piece: (text, source) => [flat(mark("!!" + text, source)).slice(2), `0-${text.length} ${source}`],
  partOfLonger: (text, source) => {
    const part = mark(text.slice(0, 20), source) + text.slice(20);
    ensureLinearString(part + "?");
    return [part, `0-20 ${source}`];
  },
};

// What a page does with it before the collection. Reflect.set makes the atom each
// time, where compiled code only compares. The collection knows that atom when a
// piece of the text exists.
const USES = {
  nothing: () => {},
  name: text => Reflect.set({}, text, true),
  nameAndPiece: text => text.slice(1) && Reflect.set({}, text, true),
};

const marksOf = text => text.taint.map(({begin, end, flow}) => `${begin}-${end} ${flow.at(-1).operation}`).join();

function check(text, first, second, collect, use) {
  const made = [];
  for (let i = 0; i < 4; i++) {
    made.push(KINDS[first](text, "location.hash"), KINDS[second](text, "window.name"));
  }
  for (const [copy] of made) {
    USES[use](copy);
  }
  for (const run of [minorgc, collect]) {
    run();
    for (const [copy, marks] of made) {
      assertEq(copy, text);
      assertEq(marksOf(copy), marks, `${first} and ${second}, ${use}`);
    }
  }
}

for (const text of TEXTS) {
  for (const first in KINDS) {
    for (const second in KINDS) {
      for (const use in USES) {
        check(text, first, second, minorgc, use);
        check(text, first, second, gc, use);
      }
    }
  }
}

// What gets a mark later is a copy, and not the string of both.
for (const text of TEXTS) {
  const [[one], [other]] = [KINDS.plain(text), KINDS.plain(text)];
  minorgc();
  assertEq(marksOf(mark(one, "location.hash")), `0-${text.length} location.hash`);
  assertEq(marksOf(one) + marksOf(other), "");
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
