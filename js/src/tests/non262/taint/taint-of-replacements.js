/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A replacement text can have signs, such as $& for the match. Each character
// of the result has the taint of the text that it comes from: the replacement,
// the text around the match or a group. A character without taint that a sign
// copies has the taint of the sign, since whoever wrote the sign decided that it
// stands there. The same holds for a split and a join, which have no signs.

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
function withTaint(text) {
  return text.split(/(\[[^\]]*\])/).map((part) =>
      part.startsWith('[') ? String.tainted(part.slice(1, -1), 'one') : part).join('');
}

const WAYS = {
  'replace with a text': (text, by) => text.replace('{x}', by),
  'replaceAll with a text': (text, by) => text.replaceAll('{x}', by),
  'replace with a pattern': (text, by) => text.replace(/{x}/, by),
  'replace with a global pattern': (text, by) => text.replace(/{x}/g, by),
  'replaceAll with a pattern': (text, by) => text.replaceAll(/{x}/g, by),
  'replace with a sticky pattern': (text, by) => text.slice(1).replace(/{x}/y, by),
  // Its own exec takes the slow way.
  'replace with an own exec': (text, by) => text.replace(Object.assign(/{x}/, {
    exec(string) {
      return RegExp.prototype.exec.call(this, string);
    },
  }), by),
};

// The text, the replacement and the result.
const CASES = [
  ['a{x}b', '[value]', 'a[value]b'],
  ['a{x}b', '[fx$$value]', 'a[fx$value]b'],
  ['a{x}b', '[$$value]', 'a[$value]b'],
  ['a{x}b', '[value$$]', 'a[value$]b'],
  ['a{x}b', '[value$]', 'a[value$]b'],
  ['a{x}b', '[fx$?$ value]', 'a[fx$?$ value]b'],
  // The sign has taint, so all that it copies has it too.
  ['a{x}b', '[fx$&value]', 'a[fx{x}value]b'],
  ['a{x}b', '[fx$`$\'$&]', 'a[fxab{x}]b'],
  ['a{x}b', '[$&]', 'a[{x}]b'],
  ['a{x}b', '[$`]', 'a[a]b'],
  ['a{x}b', '[$\']', 'a[b]b'],
  ['[a]{x}b', '<[$`$\']>', '[a]<[ab]>b'],
  // One character of the sign is enough.
  ['a{x}b', 'p$[&]q', 'ap[{x}]qb'],
  ['a{x}b', 'p[$]&q', 'ap[{x}]qb'],
  ['a{x}b', 'p$[$]q', 'ap[$]qb'],
  // The sign has no taint, whatever stands next to it.
  ['a{x}b', 'fx$$[value]', 'afx$[value]b'],
  ['a{x}b', '[fx]$$value$&', 'a[fx]$value{x}b'],
  ['a{x}b', 'p$&[value]$&q', 'ap{x}[value]{x}qb'],
  ['[a]{x}b', 'p$`$\'q', '[a]p[a]bqb'],
  ['a[{x}]b', '<$&$&>', 'a<[{x}{x}]>b'],
  ['[a]{x}[b]', '[value]$`-$\'', '[avaluea]-[bb]'],
  ['a{x}b', 'p$&q$$', 'ap{x}q$b'],
  ['a{x}b{x}c', '[fx$$]', 'a[fx$]b[fx$]c'],
  // Two characters for each.
  ['\u4e2d{x}b', '[fx$$value]', '\u4e2d[fx$value]b'],
  ['a{x}b', '[\u4e2d$$value$&]', 'a[\u4e2d$value{x}]b'],
];

// With groups, by a pattern only.
const PATTERNS = {
  'groups': [/(a)-(b)/, /(a)-(b)/g],
  'named groups': [/(?<first>a)-(?<second>b)/, /(?<first>a)-(?<second>b)/g],
};
const GROUPS = [
  ['a-b', '$2[value]$1', 'b[value]a'],
  ['a-b', '[v$2value$1]', '[vbvaluea]'],
  ['a-b', '$[2]value$1', '[b]valuea'],
  ['a-b', '[$3$1]', '[$3a]'],
  ['[a]-b', '$2value$1', 'bvalue[a]'],
  ['a-b', '[$0$2]', '[$0b]'],
  ['a-b', '[v$01$$]', '[va$]'],
];
const NAMED_GROUPS = [
  ['a-b', '[v$<second>value$<first>]', '[vbvaluea]'],
  ['a-b', '$<[second]>value', '[b]value'],
  ['a-b', '$<second>[value]$<none>.', 'b[value].'],
  ['a-[b]', '<$<second>>', '<[b]>'],
];

const problems = [];
function check(name, call, text, by, expected) {
  // Cold first, then in code that met many texts without taint.
  for (const rounds of [1, 2500]) {
    const plain = [text, by].map((part) => part.replace(/[[\]]/g, ''));
    for (let i = 1; i < rounds; i++) {
      call(...plain);
    }
    for (let i = 0; i < 3; i++) {
      const result = marked(call(withTaint(text), withTaint(by)));
      if (result !== expected) {
        problems.push(`${name}, ${text} by ${by}: ${result}, not ${expected}`);
        return;
      }
    }
    assertEq(call(...plain).taint.length, 0, name);
  }
}

for (const [name, call] of Object.entries(WAYS)) {
  for (const [text, by, expected] of CASES) {
    if (text.includes('{x}b{x}') && !/All|global/.test(name)) {
      continue;
    }
    if (name.includes('sticky')) {
      // It takes the match at the start.
      if (text === 'a{x}b' && !by.includes('$`')) {
        check(name, call, text, by, expected.slice(1));
      }
      continue;
    }
    check(name, call, text, by, expected);
  }
}
for (const [kind, patterns] of Object.entries(PATTERNS)) {
  for (const pattern of patterns) {
    for (const [text, by, expected] of [...GROUPS, ...(kind === 'groups' ? [] : NAMED_GROUPS)]) {
      check(`${kind} of ${pattern}`, (...args) => args[0].replace(pattern, args[1]), text, by, expected);
    }
  }
}
// An empty text matches before and behind each character.
check('replaceAll of an empty text', (text, by) => text.replaceAll('', by),
      'a[b]', '[fx$$]-$&', '[fx$]-a[fx$]-[bfx$]-');

// What a sign copies keeps the taint that it has, and gets that of the sign in
// between.
{
  const text = `a${String.tainted('b', 'two')}c{x}`;
  for (const pattern of ['{x}', /{x}/, /{x}/g]) {
    const result = text.replace(pattern, String.tainted('$`', 'one'));
    assertEq(result, 'abcabc');
    const sources = result.taint.map(({begin, end, flow}) =>
        `${begin}-${end} ${flow.at(-1).operation}`).join(', ');
    if (sources !== '1-2 two, 3-4 one, 4-5 two, 5-6 one') {
      problems.push(`the text before the match by ${pattern}: ${sources}`);
    }
  }
}

// Replacing by a split and a join, where signs mean nothing.
const splitAndJoin = (text, by) => text.split('{x}').join(by);
for (const [by, expected] of [['[value]', 'a[value]b[value]c'], ['[v]', 'a[v]b[v]c'],
                              ['[\u4e2d]', 'a[\u4e2d]b[\u4e2d]c'], ['[$&]', 'a[$&]b[$&]c'],
                              ['v[$$]', 'av[$$]bv[$$]c']]) {
  check('split and join', splitAndJoin, 'a{x}b{x}c', by, expected);
}

// The characters are right also when the ranges are no places in the texts, of one
// byte for each character and of two.
for (const text of ['ab{x}cdefghijklmnopqrstuvwxyz', 'ab{x}cdefghijklmnopqrstuvwxyz\u4e2d']) {
  const SIGNS = '<$&|$`|$\'|$$|$1|$<n>>';
  for (const pattern of [/[^]+/, /{x}/, /(b)/, /(?<n>b)/g, '{x}', '']) {
    const calls = {replace: (t, by) => t.replace(pattern, by)};
    if (typeof pattern === 'string' || pattern.global) {
      calls.replaceAll = (t, by) => t.replaceAll(pattern, by);
    }
    for (const [name, call] of Object.entries(calls)) {
      const expected = call(text, SIGNS);
      for (const [place, misplaced] of misplacedTaints(text)) {
        assertEq(call(misplaced, SIGNS), expected, `${name} ${pattern}, ${place}`);
        assertEq(call(misplaced, String.tainted(SIGNS, 'one')), expected, `${name} ${pattern}, ${place}`);
      }
      for (const [place, misplaced] of misplacedTaints(SIGNS)) {
        assertEq(call(text, misplaced), expected, `${name} ${pattern}, signs ${place}`);
        assertEq(call(String.tainted(text, 'one'), misplaced), expected, `${name} ${pattern}, signs ${place}`);
      }
    }
  }
}

assertEq(problems.join('\n'), '');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
