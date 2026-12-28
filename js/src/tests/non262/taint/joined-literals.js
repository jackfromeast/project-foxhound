/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The parser joins literals that stand next to each other in a sum. One with
// taint is joined when the code runs, so that each character keeps its taint.

// The characters with taint stand between brackets.
function marked(text) {
  let result = '';
  let isOpen = false;
  for (let i = 0; i < text.length; i++) {
    const isTainted = text.taint.some(({begin, end}) => begin <= i && i < end);
    if (isTainted !== isOpen) {
      result += isTainted ? '[' : ']';
      isOpen = isTainted;
    }
    result += text[i];
  }
  return result + (isOpen ? ']' : '');
}
// The other way round.
const withTaint = (code) => code.split(/(\[[^\]]*\])/).map((part) =>
    part.startsWith('[') ? String.tainted(part.slice(1, -1), 'location.hash') : part).join('');

const problems = [];
function check(code, expected) {
  // Not at the start, since code that begins with a bracket is read as JSON.
  const result = marked((0, eval)('0, ' + withTaint(code)));
  if (result !== expected) {
    problems.push(`${code}: ${result}, not ${expected}`);
  }
}

check(`'<b>' + '[value]' + '</b>'`, '<b>[value]</b>');
check(`'[one]' + '[two]'`, '[onetwo]');
check(`'[one]' + 'two' + 'three'`, '[one]twothree');
check(`'one' + 'two' + '[three]' + 'four' + 'five'`, 'onetwo[three]fourfive');
check(`'a[b]c' + 'd[e]f'`, 'a[b]cd[e]f');
check(`1 + 2 + '[value]' + 3 + 4`, '3[value]34');
check(`1 + '[value]'`, '1[value]');
check(`('a' + '[b]') + ('c' + 'd')`, 'a[b]cd');
check(`'a' + ('[b]' + 'c')`, 'a[b]c');
check(`'' + '[value]' + ''`, '[value]');
check(`'one' + 'two'`, 'onetwo');
check('`<${"[value]"}>` + "."', '<[value]>.');
check(`({key: 'a' + '[b]'}).key`, 'a[b]');
check(`Array.of('a' + '[b]').at(0)`, 'a[b]');
check(`((x) => x + '[b]' + 'c')('a')`, 'a[b]c');

// Long code is no value of an attacker, so the parser joins its literals as it
// does with those of a page, and so are literals of any other source.
for (const [source, length, expected] of [
  ['localStorage.getItem', 10000, 2], ['localStorage.getItem', 10001, 0], ['fetch.text()', 100, 0],
]) {
  const code = `'a' + 'value'`;
  const joined = (0, eval)(String.tainted(' '.repeat(length - code.length) + code, source));
  if (joined !== 'avalue' || joined.taint.length !== expected) {
    problems.push(`${length} characters of ${source}: ${joined.taint.length} ranges`);
  }
}
// The value of an input beside such code.
{
  const joined = (0, eval)(String.tainted(' '.repeat(10001) + `'a' + 'b`, 'localStorage.getItem') +
      String.tainted('value', 'location.hash') + `' + 'c'`);
  const [{flow}] = joined.taint.slice(-1);
  if (joined !== 'abvaluec' || flow.at(-1).operation !== 'location.hash') {
    problems.push(`a value behind long code: ${joined}`);
  }
}

// The code does the same with and without taint.
let state = 1;
const next = (count) => {
  state = (state * 1103515245 + 12345) & 0x7fffffff;
  return (state >> 8) % count;
};
for (let i = 0; i < 400; i++) {
  let code = '';
  let expected = '';
  let isText = false;
  for (let j = 0, parts = 2 + next(6); j < parts; j++) {
    const part = 'abcdef'.slice(0, 1 + next(3));
    if (next(4) === 0) {
      // Numbers in front of the first text are added.
      code += `${j ? ' + ' : ''}${isText || j === 0 ? 7 : "''"}`;
      expected += isText || j === 0 ? '7' : '';
      isText ||= j > 0;
    } else {
      const text = next(2) ? `[${part}]` : part;
      code += `${j ? ' + ' : ''}'${text}'`;
      expected += text;
      isText = true;
    }
  }
  if (isText) {
    check(code, expected.replaceAll('][', ''));
  }
}

// Also in a function that is compiled at its first call.
{
  const later = (0, eval)(withTaint(`0, (() => () => '<b>' + '[value]' + '</b>')()`));
  if (marked(later()) !== '<b>[value]</b>') {
    problems.push(`a later function: ${marked(later())}`);
  }
}

// Code whose ranges are no places in it means the same.
{
  const code = `0, ['a' + 'b' + 1 + 'c', (() => () => 'd' + "e\\x41" + 'f')()()]`;
  for (const [place, misplaced] of misplacedTaints(code)) {
    assertEq((0, eval)(misplaced).join(), 'ab1c,deAf', place);
  }
}

// The names of properties are those of code without taint.
const a = String.tainted('a', 'location.hash');
assertEq((0, eval)(`({ab: 1})['${a}' + 'b']`), 1);
assertEq(Object.keys((0, eval)(`({['${a}' + 'b']: 1})`)).join(), 'ab');

assertEq(problems.slice(0, 20).join('\n'), '');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
