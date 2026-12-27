// |reftest| skip-if(!xulRuntime.shell) -- needs setJitCompilerOption
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The step of a sink is in its report and in the code that it compiles, and not
// in the page's text. So each use of a text gives one step, also when a loop uses
// the same text again, or when optimized code makes one text for all its rounds.

if (getJitCompilerOptions()['offthread-compilation.enable']) {
  setJitCompilerOption('offthread-compilation.enable', 0);
}

const reports = [];
globalThis.dispatchEvent = ({info}) => reports.push(info);

const sinksIn = (text) => text.taint[0].flow.filter(
    ({operation}) => operation === 'eval' || operation === 'Function.ctor').length;

const LOOPS = {
  'one text'(text, rounds) {
    let last;
    for (let i = 0; i < rounds; i++) {
      last = text;
      (0, eval)(last);
    }
    return last;
  },
  'a join'(text, rounds) {
    let last;
    for (let i = 0; i < rounds; i++) {
      last = text + '1';
      (0, eval)(last);
    }
    return last;
  },
  'a change of case'(text, rounds) {
    let last;
    for (let i = 0; i < rounds; i++) {
      last = text.toLowerCase();
      (0, eval)(last);
    }
    return last;
  },
  'code in brackets, which is read as JSON'(text, rounds) {
    let last;
    for (let i = 0; i < rounds; i++) {
      last = '[' + text.slice(0, 1) + ']';
      (0, eval)(last);
    }
    return last;
  },
  Function(text, rounds) {
    for (let i = 0; i < rounds; i++) {
      new Function(text);
    }
    return text;
  },
};

const problems = [];
for (const [name, loop] of Object.entries(LOOPS)) {
  for (const calls of [1, 6000]) {
    for (let i = 1; i < calls; i++) {
      loop('0;', 5);
    }
    reports.length = 0;
    const text = loop(String.tainted('0;', 'location.hash'), 5);
    if (sinksIn(text) !== 0) {
      problems.push(`${name}, call ${calls}: ${sinksIn(text)} steps of the sink in the text`);
    }
    const steps = reports.map(({str}) => sinksIn(str)).join();
    if (steps !== '1,1,1,1,1') {
      problems.push(`${name}, call ${calls}: ${steps} steps in the reports`);
    }
  }
}

// The literals of the code have the step.
const literal = (0, eval)(String.tainted('0, "a literal"', 'location.hash'));
assertEq(sinksIn(literal), 1);
assertEq(sinksIn(new Function(String.tainted('return "a literal"', 'location.hash'))()), 1);
assertEq(sinksIn((0, eval)(String.tainted('["a value"]', 'location.hash'))[0]), 1);

assertEq(problems.join('\n'), '');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
