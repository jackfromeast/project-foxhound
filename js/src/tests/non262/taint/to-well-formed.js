/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// toWellFormed() writes U+FFFD in the place of half of a pair. The new text keeps
// all marks, and the call is a step also when it replaces nothing.

const input = (text, source = 'location.hash') => String.tainted(text, source);
const PAIR = '\u{1F600}', FIRST = PAIR[0], SECOND = PAIR[1], SIGN = '\uFFFD';
const rangesOf = (text) => text.taint.map(({begin, end, flow}) =>
    `${begin}-${end} ${flow.findLast(({source}) => source).operation}`).join();
// The newest step first, without the calls of this file.
const stepsOf = (text) => text.taint.map(({flow}) => flow.map(({operation}) => operation)
    .filter((operation) => operation !== 'function').join('<'));

// The text, what comes out, and its marks.
const CASES = [
  () => [input('value'), 'value', '0-5 location.hash'],
  () => [input('v\u4e2d' + PAIR), 'v\u4e2d' + PAIR, '0-4 location.hash'],
  () => [input('fx' + FIRST + 'value'), `fx${SIGN}value`, '0-8 location.hash'],
  () => [input(SECOND), SIGN, '0-1 location.hash'],
  () => [input(SECOND + FIRST + PAIR + FIRST), SIGN + SIGN + PAIR + SIGN, '0-5 location.hash'],
  () => ['own ' + FIRST + input('value') + SECOND + ' own', `own ${SIGN}value${SIGN} own`, '5-10 location.hash'],
  () => [input(FIRST) + '-' + input(SECOND, 'window.name'), `${SIGN}-${SIGN}`, '0-1 location.hash,2-3 window.name'],
  () => [FIRST + input('x'.repeat(5000)), SIGN + 'x'.repeat(5000), '1-5001 location.hash'],
  // Two halves of two inputs are a whole pair.
  () => [input(FIRST) + input(SECOND, 'window.name'), PAIR, '0-1 location.hash,1-2 window.name'],
];

for (const make of CASES) {
  const [text, wanted, ranges] = make();
  const before = JSON.stringify(text.taint);
  for (let round = 0; round < 200; round++) {
    const result = text.toWellFormed();
    assertEq(result, wanted);
    assertEq(rangesOf(result), ranges, wanted);
    for (const steps of stepsOf(result)) {
      assertEq(/^toWellFormed<(?!toWellFormed)/.test(steps), true, steps);
    }
  }
  assertEq(JSON.stringify(text.taint), before, 'the text of the page is left alone');
}

for (const text of ['value', 'v\u4e2d', FIRST, 'own' + SECOND]) {
  assertEq(text.toWellFormed().taint.length, 0);
}

if (typeof reportCompare === 'function')
  reportCompare(true, true);
