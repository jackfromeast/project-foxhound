/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A change of case and a normalization can make a character longer or join it
// with another one. The taint stays with its characters.

// The characters with taint stand between brackets.
function marked(text) {
  let result = '';
  let isOpen = false;
  const ranges = text.taint.map(({begin, end}) => [begin, end]);
  for (let i = 0; i < text.length; i++) {
    const isTainted = ranges.some(([begin, end]) => begin <= i && i < end);
    if (isTainted !== isOpen) {
      result += isTainted ? '[' : ']';
      isOpen = isTainted;
    }
    result += text[i];
  }
  return result + (isOpen ? ']' : '');
}
const plain = (text) => text.replace(/[[\]]/g, '');
// The other way round.
const withTaint = (text) => text.split(/(\[[^\]]*\])/).map((part) =>
    part.startsWith('[') ? String.tainted(part.slice(1, -1), 'one') : part).join('');

const METHODS = {
  toUpperCase: [(text) => text.toUpperCase(), [
    ['\u00df[value]z', 'SS[VALUE]Z'],
    ['a[\u00df]b[c]', 'A[SS]B[C]'],
    ['[\u00df\u00df]\u00df[x]', '[SSSS]SS[X]'],
    ['\ufb03[value]z', 'FFI[VALUE]Z'],
    ['[value]\u00df', '[VALUE]SS'],
    ['\u4e2d\u00df[value]', '\u4e2dSS[VALUE]'],
    ['\u{1f600}\u0149[v]', '\u{1f600}\u02bcN[V]'],
    // The same length.
    ['\u00e9[value]z', '\u00c9[VALUE]Z'],
    ['\u00ff[value]', '\u0178[VALUE]'],
  ]],
  toLowerCase: [(text) => text.toLowerCase(), [
    ['\u0130[VALUE]Z', 'i\u0307[value]z'],
    ['A[\u0130]B[C]', 'a[i\u0307]b[c]'],
    ['[\u0130\u0130]\u0130[X]', '[i\u0307i\u0307]i\u0307[x]'],
    ['\u00c9[VALUE]', '\u00e9[value]'],
  ]],
  'normalize NFD': [(text) => text.normalize('NFD'), [
    ['\u00e9[value]z', 'e\u0301[value]z'],
    ['a[\u00e9]z', 'a[e\u0301]z'],
    ['\u1e69\u00e9[value]', 's\u0323\u0307e\u0301[value]'],
    ['\uac01[v]x', '\u1100\u1161\u11a8[v]x'],
    // It is the same afterwards, so only the accent has taint.
    ['\u00e9e[\u0301]z', 'e\u0301e[\u0301]z'],
    ['e[\u0301]z', 'e[\u0301]z'],
    ['[value]\u00e9', '[value]e\u0301'],
    ['\u{1d15e}[v]', '\u{1d157}\u{1d165}[v]'],
  ]],
  normalize: [(text) => text.normalize(), [
    ['e\u0301[value]z', '\u00e9[value]z'],
    ['[e\u0301]z', '[\u00e9]z'],
    // One character that comes from both.
    ['e[\u0301]z', '[\u00e9]z'],
    ['[e]\u0301z', '[\u00e9]z'],
    ['e[\u0301value]z', '[\u00e9value]z'],
    ['\u1100\u1161\u11a8[v]', '\uac01[v]'],
    // Each syllable is a part of its own.
    ['\u1112\u1161\u11ab\u1100\u1173\u11af[\u1100\u1161]\u1102\u1161', '\ud55c\uae00[\uac00]\ub098'],
    ['\u4e2de\u0301\u4e2d[v]\u4e2d', '\u4e2d\u00e9\u4e2d[v]\u4e2d'],
  ]],
  'normalize NFKC': [(text) => text.normalize('NFKC'), [
    ['\ufb01[v]x', 'fi[v]x'],
    ['\uff76\uff9e[v]', '\u30ac[v]'],
    ['\uff76[\uff9e]v', '[\u30ac]v'],
  ]],
  'normalize NFKD': [(text) => text.normalize('NFKD'), [
    ['\ufdfa[v]x', `${'\ufdfa'.normalize('NFKD')}[v]x`],
  ]],
  'toLocaleLowerCase tr': [(text) => text.toLocaleLowerCase('tr'), [
    ['I[\u0130X]', '\u0131[ix]'],
    ['I\u0307[X]', 'i[x]'],
  ]],
  'toLocaleLowerCase lt': [(text) => text.toLocaleLowerCase('lt'), [
    ['\u00cc[VALUE]Z', 'i\u0307\u0300[value]z'],
  ]],
  'toLocaleUpperCase tr': [(text) => text.toLocaleUpperCase('tr'), [
    ['\u00df[i]x', 'SS[\u0130]X'],
  ]],
};

const problems = [];
for (const [name, [method, cases]] of Object.entries(METHODS)) {
  // A shell can be built without the data of the languages.
  if (name.includes('Locale') && 'I'.toLocaleLowerCase('tr') === 'i') {
    continue;
  }
  for (const [text, expected] of cases) {
    // Cold first, then in code that met many texts without taint.
    for (const rounds of [0, 2500]) {
      for (let i = 0; i < rounds; i++) {
        method(plain(text));
      }
      assertEq(method(plain(text)), plain(expected), name);
      assertEq(method(plain(text)).taint.length, 0, name);
      const result = method(withTaint(text));
      if (marked(result) !== expected || result.taint.some(({end}) => end > result.length)) {
        problems.push(`${name} of ${text}: ${marked(result)}, not ${expected}`);
      }
      const operation = name.split(' ')[0];
      assertEq(result.taint.every(({flow}) => flow.some((step) => step.operation === operation)),
               true, name);
    }
  }
}

// Many ranges, each at its own character.
const many = Array.from({length: 600}, (_, i) => i % 3 ? '\u00e9x' : '[a]').join('');
for (const [name, method, change] of [
  ['normalize NFD', (text) => text.normalize('NFD'), (text) => text.normalize('NFD')],
  ['toUpperCase', (text) => text.replaceAll('\u00e9', '\u00df').toUpperCase(),
   (text) => text.replaceAll('\u00e9', '\u00df').toUpperCase()],
]) {
  if (marked(method(withTaint(many))) !== change(many)) {
    problems.push(`${name} of many ranges`);
  }
}

// Ranges that are no places in the text give no taint outside of the result, and
// the characters stay right. The text gets longer, shorter or both.
for (const [name, [method]] of Object.entries(METHODS)) {
  for (const text of ['\u0130\u00df stra\u00dfe \u0149 ', '\u00e9\u0307 \ud55c\uae00 e\u0301 \u0130', 'plain text']) {
    const expected = method(text);
    for (const [place, misplaced] of misplacedTaints(text)) {
      const result = method(misplaced);
      assertEq(result, expected, `${name}, ${place}`);
      if (result.length !== text.length &&
          result.taint.some(({begin, end}) => begin >= end || end > result.length)) {
        problems.push(`${name}, ${place}: ${result.taint.map(({begin, end}) => `${begin}-${end}`)} of ${result.length}`);
      }
    }
  }
}

assertEq(problems.join('\n'), '');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
