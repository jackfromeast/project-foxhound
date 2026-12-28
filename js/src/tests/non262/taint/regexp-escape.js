/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// RegExp.escape writes a new text as soon as it escapes one character. Each
// character gives its marks to all that stands for it, and the call is a step
// also when it escapes nothing.

const input = (text, source = 'location.hash') => String.tainted(text, source);
// What is marked, by its source. The newest step has to be the call.
function marksOf(text) {
  return text.taint.map(({begin, end, flow}) => {
    const steps = flow.map(({operation}) => operation).filter((operation) => operation !== 'function');
    assertEq(steps[0], 'RegExp.escape');
    assertEq(steps.filter((step) => step === 'RegExp.escape').length, 1);
    return `${begin}-${end} ${steps.at(-1)}`;
  }).join();
}

// The text, what comes out, and its marks.
const CASES = [
  () => [input('value'), '\\x76alue', '0-8 location.hash'],
  () => [input('_value'), '_value', '0-6 location.hash'],
  () => [input('1+1'), '\\x31\\+1', '0-7 location.hash'],
  () => ['_' + input('a.b') + '.c', '_a\\.b\\.c', '1-5 location.hash'],
  () => ['a.' + input('b.c'), '\\x61\\.b\\.c', '6-10 location.hash'],
  () => [input('_') + '.' + input('*', 'window.name'), '_\\.\\*', '0-1 location.hash,3-5 window.name'],
  () => [input('\\') + input('x', 'window.name'), '\\\\x', '0-2 location.hash,2-3 window.name'],
  () => ['_' + input('\n') + input('u', 'window.name'), '_\\nu', '1-3 location.hash,3-4 window.name'],
  () => [input('/-#'), '\\/\\x2d\\x23', '0-10 location.hash'],
  () => ['_' + input('\0') + '.', '_\0\\.', '1-2 location.hash'],
  // Wide texts, with a line terminator, a pair, and half of one.
  () => ['\u4e2d' + input('\u2028') + input('\u6587', 'window.name'), '\u4e2d\\u2028\u6587', '1-7 location.hash,7-8 window.name'],
  () => ['_' + input('\u{1F600}') + '.', '_\u{1F600}\\.', '1-3 location.hash'],
  () => ['_' + input('\ud83d') + '.', '_\\ud83d\\.', '1-7 location.hash'],
  () => ['_' + input('a'.repeat(3000)) + '.', `_${'a'.repeat(3000)}\\.`, '1-3001 location.hash'],
];
for (const make of CASES) {
  const [text, wanted, marks] = make();
  const before = JSON.stringify(text.taint);
  for (let round = 0; round < 100; round++) {
    const escaped = RegExp.escape(text);
    assertEq(escaped, wanted);
    assertEq(marksOf(escaped), marks, JSON.stringify(wanted));
  }
  assertEq(JSON.stringify(text.taint), before, 'the text of the page is left alone');
}
for (const text of ['', '_', 'value', '\u4e2d.']) {
  assertEq(RegExp.escape(text).taint.length, 0);
}

// Each character with a mark of its own: what stands for them follows one behind
// the other, and there is nothing else.
const SIGNS = [...'ab19_^$\\.*+?()[]{}|/,-=<>#&!%:;@~\'`" \t\n\v\f\r\0\x7f\xa0\xe9', '\u2028', '\u4e2d', '\ufeff', '\ud83d', '\ude00'];
let seed = 1;
const next = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return (seed >> 8) % n; };
for (let round = 0; round < 400; round++) {
  const text = Array.from({length: 1 + next(12)}, () => SIGNS[next(SIGNS.length)]).join('');
  const escaped = RegExp.escape(text);
  let end = 0;
  for (let i = 0; i < text.length; i++) {
    const {taint, length} = RegExp.escape(text.slice(0, i) + input(text[i]) + text.slice(i + 1));
    assertEq(length, escaped.length);
    assertEq(taint.length, 1);
    assertEq(taint[0].begin, end, `${JSON.stringify(text)} ${i}`);
    end = taint[0].end;
    const part = escaped.slice(taint[0].begin, end);
    assertEq(part === text[i] || /^\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|[^xu])$/.test(part), true, JSON.stringify(part));
  }
  assertEq(end, escaped.length, JSON.stringify(text));
}

if (typeof reportCompare === 'function')
  reportCompare(true, true);
