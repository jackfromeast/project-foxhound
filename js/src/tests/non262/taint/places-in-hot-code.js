// |reftest| skip-if(!xulRuntime.shell) -- needs setJitCompilerOption
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The step of a join or of a change of case has the place of the first call,
// also when optimized code makes one string for two of them, moves them out of
// a function that it inlined, or needs them only when it is left.

const input = (text) => String.tainted(text, 'location.search');

if (getJitCompilerOptions()['offthread-compilation.enable']) {
  setJitCompilerOption('offthread-compilation.enable', 0);
}

// The steps of a text without the calls, the oldest first, each with its function.
const placesOf = (text) => text.taint[0].flow.toReversed()
    .filter(({operation, location}) => operation !== 'function' && location.line > 0)
    .map(({operation, location, repeats}) =>
        `${operation} ${location.function}@${location.line}:${location.pos}${repeats ? ' repeats' : ''}`)
    .join(', ');

const problems = [];
function check(name, first, later) {
  if (first !== later) {
    problems.push(`${name}\n  first ${first}\n  later ${later}`);
  }
}

function changeCase(text) {
  const before = text.length;
  const lower = text.toLowerCase();
  const upper = lower.toUpperCase();
  return before > 1 ? upper : '';
}

function twoEqual(text) {
  const joined = text + '!';
  const again = text + '!';
  const lower = text.toLowerCase();
  const lowerAgain = text.toLowerCase();
  return [joined, again, lower, lowerAgain];
}

{
  const run = () => placesOf(changeCase(input('Text')));
  const runTwo = () => twoEqual(input('Text')).map(placesOf).join(' | ');
  const [first, firstTwo] = [run(), runTwo()];
  assertEq(first.includes('toLowerCase changeCase@') && first.includes('toUpperCase changeCase@'), true);
  for (let i = 0; i < 20000; i++) {
    changeCase('Text ' + i % 9);
    twoEqual('Text ' + i % 9);
  }
  check('changes of case', first, run());
  check('two equal joins and changes of case', firstTwo, runTwo());
}

// Joins whose text is needed only on a path that runs for the first time after
// the code was optimized.
function link(url, title, text, open) {
  let html = '<a href="' + url;
  html = html + '" title="';
  html = html + title;
  html = html + '" rel="x">';
  html = html + text;
  html = html + '</a>';
  if (open) {
    return html.concat('');
  }
  return 0;
}
// The same code again, that has not run yet.
const freshLink = (0, eval)(`(${link})`);

{
  const run = (call) => placesOf(call(input('U'), 'T', 'X', true));
  const other = (0, eval)(`(${link})`);
  const first = run(other);
  assertEq(first.split(', ').filter((step) => step.startsWith('concat ')).length, 6);
  for (let i = 0; i < 30000; i++) {
    freshLink('u' + i % 9, 't' + i % 7, 'x' + i % 5, false);
  }
  check('joins that optimized code leaves out', first, run(freshLink));
}

// A small function that a loop calls with the same texts. Optimized code inlines
// it and moves its joins in front of the loop.
function row(url, title, text) {
  let html = '<a href="' + url;
  html = html + '" title="';
  html = html + title;
  html = html + '" rel="x">';
  html = html + text;
  html = html + '</a>';
  return html;
}
function rows(url, title, text, count) {
  let last = '';
  for (let i = 0; i < count; i++) {
    last = row(url, title, text);
  }
  return last;
}

{
  const run = () => placesOf(rows(input('U'), 'T', 'X', 3));
  const first = run();
  assertEq(first.split(', ').filter((step) => step.startsWith('concat row@')).length, 6);
  for (let i = 0; i < 6000; i++) {
    rows('u' + i % 9, 't' + i % 7, 'x' + i % 5, 20);
  }
  check('joins that optimized code moves out of a function', first, run());
}

// A join in a function that is given to map, which optimized code inlines too.
{
  const list = [1, 2, 3];
  const joinEach = (text) => list.map(function each() {
    return text + '!';
  });
  const run = () => placesOf(joinEach(input('ab'))[2]);
  const first = run();
  assertEq(first.includes('concat each@'), true);
  for (let i = 0; i < 6000; i++) {
    joinEach('ab' + i % 5);
  }
  // The first one with taint can throw the optimized code away.
  const later = new Set(Array.from({length: 300}, run));
  check('a join in a function given to map', first, [...later].join(' or '));
}

assertEq(problems.join('\n'), '');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
