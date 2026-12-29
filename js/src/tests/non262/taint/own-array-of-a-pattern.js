// |reftest| fails -- a pattern that gives an array of the page adds a step to its texts in each call
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The result of a match by a pattern is the engine's, and its texts get a step.
// Here it is an array that the page keeps, so its text must stay as it is.

const PATTERNS = {
  'a pattern with an own Symbol.match': (list) =>
      Object.assign(/a/, {[Symbol.match]: () => list}),
  'a pattern with an own exec': (list) => Object.assign(/a/, {exec: () => list}),
  'a class of patterns': (list) => new (class extends RegExp {
    [Symbol.match]() {
      return list;
    }
  })('a'),
};

const problems = [];
for (const [name, make] of Object.entries(PATTERNS)) {
  const list = [String.tainted('a text', 'one')];
  const pattern = make(list);
  for (let i = 0; i < 10; i++) {
    assertEq('x'.match(pattern), list);
  }
  const steps = list[0].taint[0].flow.length - 1;
  if (steps !== 0) {
    problems.push(`${name}: ${steps} steps`);
  }
}
assertEq(problems.join(', '), '');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
