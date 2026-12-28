/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A list with one text gives this text as its join, without a new one. The page
// called it all the same, so it is a step. `x.split('<').join('')` removes a sign,
// and where the input has none, only the step tells what the page would have put
// in its place. The compilers have a way of their own for such a list.

const input = (text) => String.tainted(text, 'location.hash');
// The newest step last, without the calls of this file.
const stepsOf = ({text}) => text.taint[0].flow.toReversed()
    .filter(({operation}) => operation !== 'function')
    .map(({operation, arguments: [operand]}) => operation === 'Array.join' ? `join(${operand})` : operation);

const JOINS = [
  [(list) => list.join(''), 'join()'],
  [(list) => list.join(), 'join(,)'],
  [(list) => list.join('&amp;'), 'join(&amp;)'],
  [(list) => list.join('\u4e2d'), 'join(\u4e2d)'],
  [(list) => list.toString(), 'join(,)'],
  [(list) => String(list), 'join(,)'],
  [(list) => `${list}`, 'join(,)'],
];

for (const [join, step] of JOINS) {
  // Before and behind the compilers.
  for (const rounds of [1, 200, 20000]) {
    for (let i = 0; i < rounds; i++) {
      assertEq(join(['own text ' + i % 7]).length, 10);
    }
    for (const text of ['a', 'value', 'v\u4e2d', 'x'.repeat(3000)]) {
      const list = [input(text)];
      const joined = join(list);
      assertEq(joined, text);
      assertEq(stepsOf({text: joined}).join(), `location.hash,${step}`, `${join} behind ${rounds}`);
      assertEq(joined.taint.map(({begin, end}) => `${begin}-${end}`).join(), `0-${text.length}`);
      assertEq(stepsOf({text: list[0]}).join(), 'location.hash', 'the text in the list is left alone');
    }
    assertEq(join(['own text']).taint.length, 0);
    assertEq(join([]), '');
  }
}

// Only the marked part of a text stays marked.
const part = [`own ${input('value')} own`].join('/');
assertEq(part.taint.map(({begin, end}) => `${begin}-${end}`).join(), '4-9');

// What removes a sign says so.
assertEq(stepsOf({text: input('value').split('<').join('')}).join(), 'location.hash,split,join()');

// The new text shares the characters of the one in the list.
if (typeof byteSize === 'function') {
  const long = [input('x'.repeat(1e6))];
  assertEq(byteSize(long.join('')) < 1e5, true);
}

// The joins of a loop do not make the flow longer without an end.
let text = input('value');
for (let i = 0; i < 3000; i++) {
  text = [text].join('');
}
assertEq(text.taint[0].flow.length < 30, true);

if (typeof reportCompare === 'function')
  reportCompare(true, true);
