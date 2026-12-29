// |reftest| skip-if(!xulRuntime.shell) fails -- a join or a change of case that leaves a loop gives one string to all rounds, and a sink adds its step to that in each round
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

if (!getJitCompilerOptions()['ion.enable']) {
  throw new Error('fails only in optimized code, so this setting has nothing to show');
}
setJitCompilerOption('baseline.warmup.trigger', 100);
setJitCompilerOption('ion.warmup.trigger', 1500);
setJitCompilerOption('offthread-compilation.enable', 0);

const LOOPS = {
  join(text, rounds) {
    let last;
    for (let i = 0; i < rounds; i++) {
      last = text + '1';
      (0, eval)(last);
    }
    return last;
  },
  toLowerCase(text, rounds) {
    let last;
    for (let i = 0; i < rounds; i++) {
      last = text.toLowerCase();
      (0, eval)(last);
    }
    return last;
  },
};

const problems = [];
for (const [name, loop] of Object.entries(LOOPS)) {
  const sinks = () => loop(String.tainted('0;', 'one'), 5).taint[0].flow.filter(
      ({operation}) => operation === 'eval').length;
  assertEq(sinks(), 1, name);
  for (let i = 0; i < 6000; i++) {
    loop('0;', 5);
  }
  // The first one with taint can throw the optimized code away.
  let most = 0;
  for (let i = 0; i < 3000; i++) {
    most = Math.max(most, sinks());
  }
  if (most !== 1) {
    problems.push(`${name}: ${most} steps of the sink`);
  }
}
assertEq(problems.join(), '');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
