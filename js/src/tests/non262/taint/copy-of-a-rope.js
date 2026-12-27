// |reftest| skip-if(!xulRuntime.shell) -- needs newString
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A string method that gives its text back copies it, and the copy of a rope can
// be a rope of the same two parts. A part can have become a Latin-1 atom since,
// so that the new rope would be short enough to be stored inline, which a shell
// with assertions does not allow.

const LETTERS = 'abcdefghijklmnopqrstuvwxyz'.repeat(4);
const METHODS = {
  slice: (text) => text.slice(0),
  substring: (text) => text.substring(0),
  replace: (text) => text.replace('#', '-'),
  replaceAll: (text) => text.replaceAll('#', '-'),
  repeat: (text) => text.repeat(1),
  padStart: (text) => text.padStart(1),
};
const operations = ({taint}) => taint.map(({begin, end, flow}) =>
    `${begin}-${end} ` + flow.map(({operation}) => operation)
        .filter((operation) => operation !== 'function').join('<')).join();

for (const twoByte of [true, false]) {
  // Up to 32 Latin-1 characters fit inline, and longer texts are ropes.
  for (let length = 2; length <= 40; length++) {
    for (const [operation, method] of Object.entries(METHODS)) {
      for (const taintAtEnd of [true, false]) {
        const part = newString(LETTERS.slice(0, length), {twoByte});
        const tainted = String.tainted('xy', 'one');
        const rope = taintAtEnd ? part + tainted : tainted + part;
        const first = operations(rope);
        // The lookup makes the part an atom.
        ({})[part];

        const name = `${operation} of ${length} and 2 characters`;
        const copy = method(rope);
        assertEq(operations(copy), first.replace(' ', ` ${operation}<`), name);
        assertEq(operations(rope), first, `${name}, the text itself`);
        assertEq(copy, taintAtEnd ? LETTERS.slice(0, length) + 'xy' : 'xy' + LETTERS.slice(0, length), name);
      }
    }
  }
}

if (typeof reportCompare === 'function')
  reportCompare(true, true);
