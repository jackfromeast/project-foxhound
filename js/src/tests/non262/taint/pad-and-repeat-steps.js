/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// padStart, padEnd, repeat, replace, the methods for HTML such as link, and
// toLocaleString of a list join their result, which are no joins of the page. A
// join that the page makes is one, also in a function that replace calls, and so
// is that of String.raw, which has no other step.

const input = (text = 'fxvalue') => String.tainted(text, 'location.hash');
const page = (text) => String.tainted(text, 'window.name');
function steps(text) {
  const ranges = [];
  for (const {begin, end, flow} of text.taint) {
    const history = flow.map(({operation}) => operation)
        .filter((operation) => operation !== 'function').reverse().join('>');
    const last = ranges.at(-1);
    if (last?.end === begin && last.history === history) {
      last.end = end;
    } else {
      ranges.push({begin, end, history});
    }
  }
  return `${text} ` + ranges.map(({begin, end, history}) => `${begin}-${end} ${history}`).join();
}

const CASES = {
  'padStart': [() => input().padStart(10, '-'), '---fxvalue 3-10 location.hash>padStart'],
  'padEnd': [() => input().padEnd(10), 'fxvalue    0-7 location.hash>padEnd'],
  'padEnd by an input': [() => 'own'.padEnd(12, input()), 'ownfxvaluefx 3-12 location.hash>padEnd'],
  'padStart of one input by another': [() => page('own').padStart(12, input()),
                                       'fxvaluefxown 0-9 location.hash>padStart,9-12 window.name>padStart'],
  'padEnd of a long text': [() => input().padEnd(50, '-'), `${'fxvalue'.padEnd(50, '-')} 0-7 location.hash>padEnd`],
  'padEnd with nothing to fill': [() => input().padEnd(3), 'fxvalue 0-7 location.hash>padEnd'],
  'repeat': [() => input().repeat(3), 'fxvaluefxvaluefxvalue 0-21 location.hash>repeat'],
  'repeat of a part': [() => ('own ' + input('fx')).repeat(2),
                       'own fxown fx 4-6 location.hash>concat>repeat,10-12 location.hash>concat>repeat'],
  'repeat once': [() => input().repeat(1), 'fxvalue 0-7 location.hash>repeat'],
  'repeat of a long text': [() => input('fxvalue'.repeat(9)).repeat(3).slice(0, 7), 'fxvalue 0-7 location.hash>repeat>slice'],
  'replace by a text': [() => input('a_b_c').replace(/_/g, ' '),
                        'a b c 0-1 location.hash>replace,2-3 location.hash>replace,4-5 location.hash>replace'],
  'a join in a function of replace': [() => input('a_b').replace(/_/, (match) => match + '!'),
                                      'a_!b 0-1 location.hash>replace,1-2 location.hash>replace>concat>replace,3-4 location.hash>replace'],
  'the same for a text': [() => 'a_b'.replace('_', () => input('x') + '!'), 'ax!b 1-2 location.hash>concat>replace'],
  'joins of the page around it': [() => 'a' + input('x').padEnd(3, '-') + 'b', 'ax--b 1-2 location.hash>padEnd>concat>concat'],
  'String.raw': [() => String.raw`a${input('x')}`, 'ax 1-2 location.hash>concat'],
  'toLocaleString of a list': [() => [input(), page('own')].toLocaleString(),
                               'fxvalue,own 0-7 location.hash>Array.join,8-11 window.name>Array.join'],
  'toLocaleString of a list with one text': [() => [input()].toLocaleString(), 'fxvalue 0-7 location.hash>Array.join'],
  // The sign that link() writes in the place of a quote is of the browser.
  'link': [() => input().link(page('a"b')),
           '<a href="a&quot;b">fxvalue</a> 9-10 window.name>link,16-17 window.name>link,19-26 location.hash>link'],
  'a join behind bold': [() => input().bold() + '!', '<b>fxvalue</b>! 3-10 location.hash>bold>concat'],
};
for (const method of ['big', 'blink', 'bold', 'fixed', 'italics', 'small', 'strike', 'sub', 'sup', 'anchor',
                      'fontcolor', 'fontsize', 'link']) {
  const html = 'fxvalue'[method]('own'), begin = html.indexOf('fxvalue');
  CASES[method + ' alone'] = [() => input()[method]('own'), `${html} ${begin}-${begin + 7} location.hash>${method}`];
}
const problems = [];
for (const [name, [run, expected]] of Object.entries(CASES)) {
  // At first and when the code is optimized, which can move a join out of the
  // method that it is in.
  for (const rounds of [1, 3000]) {
    let result;
    for (let i = 0; i < rounds; i++) {
      result = run();
    }
    if (steps(result) !== expected) {
      problems.push(`${name}, ${rounds} times: ${steps(result)}, not ${expected}`);
    }
  }
}

// The same calls in a loop that the compiler knows all of.
function inALoop(text) {
  let last;
  for (let i = 0; i < 6000; i++) {
    last = [text.repeat(2), text.padEnd(12, '-'), text.replace('v', '-')];
  }
  return last;
}
for (let i = 0; i < 3; i++) {
  inALoop('plain');
}
const last = inALoop(input()).map(steps).join(' | ');
if (last !== 'fxvaluefxvalue 0-14 location.hash>repeat | fxvalue----- 0-7 location.hash>padEnd | ' +
    'fx-alue 0-2 location.hash>replace,3-7 location.hash>replace') {
  problems.push(`in a loop: ${last}`);
}
assertEq(problems.join('\n'), '');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
