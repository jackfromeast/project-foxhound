// |reftest| shell-option(--fast-warmup) skip-if(!xulRuntime.shell) -- needs setJitCompilerOption
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// One character of a text with taint keeps it in optimized code, also where the
// compiler could make it out of the number of the character.

if (getJitCompilerOptions()['offthread-compilation.enable']) {
  setJitCompilerOption('offthread-compilation.enable', 0);
}

// The index |i| is 0.
const CALLS = [
  's.slice(0, 1)', 's.slice(-1)', 's.slice(i, 1)', 's.slice(i, i + 1)', 's.slice(~i)',
  's.substring(0, 1)', 's.substring(i, i + 1)',
  's.substr(0, 1)', 's.substr(-1)', 's.substr(i, 1)', 's.substr(~i)',
  's.charAt(0)', 's.charAt(i)', 's[0]', 's[i]',
  's.at(0)', 's.at(-1)', 's.at(i)', 's.at(~i)',
  // Compared before, as routers and parsers do.
  's.slice(0, 1) === "b" ? s.slice(0, 1) : ""',
  's.charAt(0) === "b" ? s.charAt(0) : ""',
  's[0] === "b" ? s[0] : ""',
  's.at(0) === "b" ? s.at(0) : ""',
  's.codePointAt(0) === 98 ? s.at(0) : ""',
  // The first character of the result has the taint of the slice.
  's.slice(0, 1).toUpperCase() + s.slice(1)',
  's.slice(0, 1) + "x"',
  's.slice(-1) + "x"',
  '(s + "x").slice(0, 1)',
  '("x" + s).slice(-1)',
];

const marksOf = (text) => text.taint.map(({begin, end, flow}) =>
    `${begin}-${end} ` + flow.map(({operation}) => operation)
        .filter((operation) => operation !== 'function').join('<')).join();

const problems = [];
for (const call of CALLS) {
  // A realm of its own, since the methods that are written in script share what
  // they have met within a realm.
  const make = () => newGlobal({sameCompartmentAs: globalThis})
      .evaluate(`(function (s, i) { return ${call}; })`);
  const input = () => String.tainted('banana', 'one');
  const first = marksOf(make()(input(), 0));
  assertEq(first.startsWith('0-1 '), true, `${call} at first: ${first}`);

  const hot = make();
  for (let i = 0; i < 6000; i++) {
    hot(`banana ${i % 7}`, 0);
  }
  for (let i = 0; i < 20; i++) {
    const later = marksOf(hot(input(), 0));
    if (later !== first) {
      problems.push(`${call}: ${first} at first, later ${later || 'no taint'}`);
      break;
    }
  }
  assertEq(hot('banana', 0).taint.length, 0, `${call} without taint`);
}

// A number holds no taint, so a text that is made of one has none in any code.
const fromNumbers = (s, i) => String.fromCharCode(s.charCodeAt(i)) +
    String.fromCodePoint(s.codePointAt(0));
for (let i = 0; i < 6000; i++) {
  assertEq(fromNumbers(i % 2 ? 'banana' : String.tainted('banana', 'one'), 0).taint.length, 0);
}

assertEq(problems.join('\n'), '');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
