// |reftest| skip-if(!xulRuntime.shell) -- needs newGlobal and ensureLinearString
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Code that ran often with texts without taint, and is compiled for them, gets a
// text with taint. The result has the flows and the places of a first call. The
// plain texts before and after it have no taint.

const ROUNDS = 400;

// The optimizing compiler steps in after a quarter of the rounds, on this thread.
if (getJitCompilerOptions()['ion.warmup.trigger'] > ROUNDS / 4) {
  setJitCompilerOption('baseline.warmup.trigger', 10);
  setJitCompilerOption('ion.warmup.trigger', ROUNDS / 4);
}
setJitCompilerOption('offthread-compilation.enable', 0);

const CALLS = {
  slice: 's.slice(1)',
  sliceAll: 's.slice(0)',
  substring: 's.substring(1, 30)',
  substr: 's.substr(1)',
  replace: 's.replace("b", "c")',
  replaceNothing: 's.replace("#", "c")',
  replaceByFunction: 's.replace("b", (match) => match + "!")',
  replaceAll: 's.replaceAll("b", "c")',
  replaceAllNothing: 's.replaceAll("#", "c")',
  padStart: 's.padStart(60, "xy")',
  padStartNothing: 's.padStart(2)',
  padEnd: 's.padEnd(60)',
  repeat: 's.repeat(2)',
  repeatOnce: 's.repeat(1)',
  trim: 's.trim()',
  trimStart: 's.trimStart()',
  trimEnd: 's.trimEnd()',
  split: 's.split("-").join("|")',
  splitCharacters: 's.split("").join("|")',
  forOf: '(() => { let all = ""; for (const c of s) all += c + "|"; return all; })()',
  concat: 's + "x"',
  concatItself: 's + s',
  trimThenSlice: 's.trim().slice(1)',
  sliceThenTrim: 's.slice(1).trim()',
  trimTwice: 's.trim() + "|" + s.trim()',
  json: 'JSON.parse(JSON.stringify([s]))[0]',
};

const LATIN1 = '  ab-c "quoted" and more of the text, long enough not to be inline  ';
const TWO_BYTE = LATIN1.replace('more', 'm\u20acr\u4e00');

const partlyTainted = (text) =>
    text.slice(0, 3) + String.tainted(text.slice(3, 20), 'one') +
    text.slice(20, 25) + String.tainted(text.slice(25), 'two');
const linear = (text) => { ensureLinearString(text); return text; };

// Each kind of string, with taint or without.
const KINDS = {
  rope: (text, taint) => (taint ? partlyTainted(text) : text) + ' ',
  linear: (text, taint) => linear((taint ? partlyTainted(text) : text) + ' '),
  dependent: (text, taint) =>
      linear('0123456789' + (taint ? partlyTainted(text) : text) + '0123456789').slice(10, -10),
  inline: (text, taint) =>
      linear((taint ? String.tainted(text.slice(0, 9), 'one') : text.slice(0, 9)) + ' '),
  character: (text, taint) => taint ? String.tainted('b', 'one') : 'b',
  whollyTainted: (text, taint) => taint ? String.tainted(text, 'one') : text + ' ',
};

// The steps that the code of a call added, with their places.
function marksOf(text) {
  const ranges = text.taint.map(({begin, end, flow}) => {
    const steps = flow.filter(({operation, location}) => operation !== 'function' && location.filename === 'call');
    return `${begin}-${end}:` + steps.map(({operation, arguments: args, location, repeats}) =>
        `${operation}(${(args ?? []).join('|')})@${location.line}:${location.pos}-` +
        `${location.next_line}:${location.next_pos}${repeats ? '+' : ''}`).join('<');
  });
  return `${text.length}{${ranges.join(';')}}`;
}

// The methods that are written in script share their caches within a realm, so
// each case has one of its own.
function compiled(code) {
  const realm = newGlobal({sameCompartmentAs: this});
  realm.evaluate(`function call(s) { return ${code}; }`, {fileName: 'call'});
  return realm.call;
}

function check(name, call, make, expected) {
  const plain = Array.from({length: 8}, () => make(false));
  for (let i = 0; i < ROUNDS; i++) {
    call(i < ROUNDS - 8 ? plain[i & 7] : make(false));
  }
  const text = make(true);
  const own = marksOf(text);
  for (let i = 0; i < 3; i++) {
    assertEq(marksOf(call(text)), expected, name);
    assertEq(call(make(false)).taint.length, 0, `${name}: a plain text after it`);
  }
  assertEq(marksOf(text), own, `${name}: the text itself`);
  assertEq(plain.every((each) => each.taint.length === 0), true, `${name}: the plain texts before it`);
}

for (const [method, code] of Object.entries(CALLS)) {
  for (const [kind, makeKind] of Object.entries(KINDS)) {
    for (const text of [LATIN1, TWO_BYTE]) {
      const make = (taint) => makeKind(text, taint);
      const name = `${method}, ${kind}, ${text === LATIN1 ? 'Latin-1' : 'two bytes'}`;
      const met = compiled(code);
      const expected = marksOf(met(make(true)));
      check(name, compiled(code), make, expected);
      // The same call when a text with taint was the first that it ever got.
      check(`${name}, after a text with taint`, met, make, expected);
    }
  }
}

if (typeof reportCompare === 'function')
  reportCompare(true, true);
