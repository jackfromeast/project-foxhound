// |reftest| shell-option(--fast-warmup) skip-if(!xulRuntime.shell) -- needs getJitCompilerOptions
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Each call adds one step to the flow of its own result. Optimized code must not
// give two equal calls one string, nor all rounds of a loop.

const TEXT = 'the quick brown fox jumps over the lazy dog';
const ROUNDS = 10;

const TWICE = {
  slice: (text) => [text.slice(1, 40), text.slice(1, 40)],
  substring: (text) => [text.substring(1, 40), text.substring(1, 40)],
  substr: (text) => [text.substr(1, 40), text.substr(1, 40)],
  replace: (text) => [text.replace('q', 'zz'), text.replace('q', 'zz')],
  trim: (text) => [text.trim(), text.trim()],
};
const LOOPS = {
  slice(text) {
    let last;
    for (let i = 0; i < ROUNDS; i++) last = text.slice(1, 40);
    return [last];
  },
  replace(text) {
    let last;
    for (let i = 0; i < ROUNDS; i++) last = text.replace('q', 'zz');
    return [last];
  },
  trim(text) {
    let last;
    for (let i = 0; i < ROUNDS; i++) last = text.trim();
    return [last];
  },
};

if (getJitCompilerOptions()['offthread-compilation.enable']) {
  setJitCompilerOption('offthread-compilation.enable', 0);
}

const problems = [];
for (const [kind, calls] of Object.entries({TWICE, LOOPS})) {
  for (const [operation, call] of Object.entries(calls)) {
    let most = 0;
    for (let i = 0; i < 8000; i++) {
      for (const result of call(i % 2 ? TEXT : String.tainted(TEXT, 'one'))) {
        for (const {flow} of result.taint) {
          most = Math.max(most, flow.filter((step) => step.operation === operation).length);
        }
      }
    }
    if (most !== 1) {
      problems.push(`${operation} (${kind}) has up to ${most} steps`);
    }
  }
}
assertEq(problems.join(', '), '');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
