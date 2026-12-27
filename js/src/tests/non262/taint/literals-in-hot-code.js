// |reftest| skip-if(!xulRuntime.shell) -- needs setJitCompilerOption
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A literal of code that an attacker can fill keeps its taint when the code is
// optimized. The optimizing compiler makes atoms of the other literals, and an
// atom holds no taint.

if (getJitCompilerOptions()['offthread-compilation.enable']) {
  setJitCompilerOption('offthread-compilation.enable', 0);
}

// Not at the start, since code that begins with a bracket is read as JSON.
const tainted = (code, source = 'location.hash') =>
    (0, eval)(String.tainted(`0, ${code}`, source));
const operations = (text) => text.taint.length === 0 ? 'no taint' :
    text.taint[0].flow.map(({operation}) => operation)
        .filter((operation) => operation !== 'function').join('<');

const problems = [];
function check(name, call) {
  const first = operations(call(0));
  assertEq(first.endsWith('location.hash'), true, `${name} at first: ${first}`);
  const later = new Set();
  for (let i = 1; i < 6000; i++) {
    later.add(operations(call(i)));
  }
  if (later.size !== 1 || !later.has(first)) {
    problems.push(`${name}: ${first} at first, later ${[...later].join(' or ')}`);
  }
}

check('a literal', tainted('(function () { return "a value of the input"; })'));
check('a short literal', tainted('(function () { return "a"; })'));
check('one of two literals',
      tainted('(function (i) { return i % 2 ? "first value" : "second value"; })'));
check('a literal in an object', tainted('(function () { return {key: "value"}.key; })'));
check('a literal in a loop', tainted(`(function () {
  let last;
  for (let i = 0; i < 5; i++) {
    last = "a value";
  }
  return last;
})`));
check('a literal of an inlined function', tainted(`(function () {
  const inner = (function () { return "a value"; });
  return inner();
})`));

// The literal reaches code that met only texts without taint, and whose tests
// for taint the compiler may leave out for a constant.
const CALLS = {
  trim: 't.trim()',
  slice: 't.slice(1)',
  replace: 't.replace("b", "c")',
  concat: 't + "x"',
  toLowerCase: 't.toLowerCase()',
  charAt: 't.charAt(1)',
  index: 't[1]',
  padStart: 't.padStart(20)',
  split: 't.split("b")[0]',
};
for (const [name, call] of Object.entries(CALLS)) {
  const one = (0, eval)(`(function (t) { return ${call}; })`);
  for (let i = 0; i < 3000; i++) {
    one(` abc ${i % 7}`);
  }
  const callIt = tainted('(function (one) { return one(" abc "); })');
  check(`${name} of a literal`, () => callIt(one));
}

// A page that fetches its code and runs it has taint on each literal. Those lose
// it in optimized code, or each join with one would be a call.
{
  const size = tainted('(function (i, optimized) { return String(optimized()) + i + "px"; })',
                       'fetch.text()');
  let last = '';
  for (let i = 0; i < 6000; i++) {
    last = size(1, inIon);
  }
  // Some settings of the shell have no optimizing compiler.
  if (last.startsWith('true') && operations(last) !== 'no taint') {
    problems.push(`a literal of fetched code: ${operations(last)}`);
  }
}

// One parameter of the address in such code.
{
  const code = String.tainted('0, (function () { return "', 'fetch.text()') +
      String.tainted('a value', 'location.search') +
      String.tainted('"; })', 'fetch.text()');
  const reflected = (0, eval)(code);
  for (let i = 0; i < 6000; i++) {
    reflected();
  }
  const later = operations(reflected());
  if (!later.endsWith('location.search')) {
    problems.push(`a parameter in fetched code: ${later}`);
  }
}

assertEq(problems.join('\n'), '');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
