// |reftest| skip-if(!xulRuntime.shell) -- needs ensureLinearString
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// What happened to a joined text as a whole stands on the rope, and its two
// halves do not have it. A result that is made of the halves has it all the
// same, as if the text were in one piece.

const LETTERS = 'abcdefghijklmnopqrstuvwxyz'.repeat(2);
const DIGITS = '0123456789'.repeat(4);
const left = String.tainted(LETTERS, 'location.search');
const right = String.tainted(DIGITS, 'location.hash');
const JOINED = {
  concat: () => left.concat(right),
  'concat with a plain text': () => left.concat(DIGITS),
  'concat to a plain text': () => LETTERS.concat(right),
  repeat: () => left.repeat(2),
  padStart: () => left.padStart(92, '0123456789'),
  padEnd: () => left.padEnd(92, '0123456789'),
  replace: () => left.replace(/$/, right),
  'a source of its own': () => String.tainted(LETTERS + DIGITS, 'window.name'),
  'a source of its own over two others':
      () => String.tainted(left + right, 'window.name'),
  'three parts': () => left.concat(right).concat(left),
};
const PARTS = {
  'slice, left': (text) => text.slice(3, 40),
  'slice, a few characters': (text) => text.slice(3, 9),
  'slice, one character': (text) => text.slice(3, 4),
  'slice, the left half': (text) => text.slice(0, 52),
  'slice, the right half': (text) => text.slice(52, 92),
  'slice, right': (text) => text.slice(-30),
  'slice, both': (text) => text.slice(40, 80),
  'slice, a few of both': (text) => text.slice(50, 55),
  'slice, nothing': (text) => text.slice(60, 60),
  'slice of a slice': (text) => text.slice(2, 48).slice(4, 40),
  substring: (text) => text.substring(60, 90),
  substr: (text) => text.substr(5, 20),
  'replace, left': (text) => text.replace('def', '-'),
  'replace, right': (text) => text.replace('678', right),
  'replace, both': (text) => text.replace('yz01', '-'),
  'replace, the left half': (text) => text.replace(LETTERS, ''),
  'replace, the right half': (text) => text.replace(DIGITS, ''),
  'replace, the start': (text) => text.replace('', right),
  'replace, nothing': (text) => text.replace('', ''),
};
const steps = ({taint}) => taint.map(({begin, end, flow}) =>
    `${begin}-${end} ` + flow.map(({operation}) => operation)
        .filter((operation) => operation !== 'function').join('<')).join();
const before = [steps(left), steps(right)].join();

for (const [how, join] of Object.entries(JOINED)) {
  for (const [name, part] of Object.entries(PARTS)) {
    const text = join();
    const whole = steps(text);
    const inOnePiece = part(ensureLinearString(join()));
    const result = part(text);
    assertEq(result, inOnePiece, `${name} of ${how}`);
    assertEq(steps(result), steps(inOnePiece), `${name} of ${how}`);
    assertEq(steps(text), whole, `${name} of ${how}, the text itself`);
  }
}

assertEq(steps(left.padEnd(92, '-').slice(3, 40)),
         '0-37 slice<padEnd<concat<location.search');
assertEq(steps(left.concat(right).replace(LETTERS, '')),
         '0-40 replace<concat<location.hash');
assertEq([steps(left), steps(right)].join(), before);

// The characters are right when the ranges of a half or of the whole are no places
// in it. A build with assertions refuses to join such a text.
for (const [place, half] of getBuildConfiguration('debug') ? [] : misplacedTaints(LETTERS)) {
  const texts = {
    'the left half': () => half + DIGITS,
    'the right half': () => LETTERS + half,
    'both halves': () => half + half,
    'three parts': () => (half + right).concat(half),
    'the whole': () => {
      const whole = LETTERS + DIGITS;
      setTaintRanges(whole, half.taint.map(({begin, end}) => [begin, end]), half);
      return whole;
    },
  };
  for (const [how, join] of Object.entries(texts)) {
    for (const [name, part] of Object.entries(PARTS)) {
      const plain = `#${join()}`.split('').slice(1).join('');
      assertEq(part(join()), String(part(plain)), `${name}, ${place} in ${how}`);
    }
  }
}

if (typeof reportCompare === 'function')
  reportCompare(true, true);
