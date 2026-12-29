/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The result of a string method can be a text that the page already has, such as
// the only replacement. Its flow has the step of the method, that of the page's
// text has not.

const operations = (text) => text.taint.map(({flow}) =>
    flow.map(({operation}) => operation)
        .filter((operation) => operation !== 'function').join('<')).join();

// Such a pattern does not take the fast way, but its result is the engine's.
const withOwnExec = (pattern) => Object.assign(pattern, {
  exec(text) {
    return RegExp.prototype.exec.call(this, text);
  },
});

const METHODS = {
  replace: {
    'a function': (text) => 'a'.replace('a', () => text),
    'a string': (text) => 'a'.replace('a', text),
    'a pattern': (text) => 'abc'.replace(/^.*$/, text),
    'a global pattern': (text) => 'abc'.replace(/^.*$/g, text),
    'a pattern and a function': (text) => 'abc'.replace(/^.*$/, () => text),
    'an own method': (text) => 'a'.replace({[Symbol.replace]: () => text}),
    'no match': (text) => text.replace('#', 'x'),
    'no match of a pattern': (text) => text.replace(/#/, 'x'),
    'no match of a global pattern': (text) => text.replace(/#/g, 'x'),
    'no match and a function': (text) => text.replace('#', () => 'x'),
  },
  replaceAll: {
    'a function': (text) => 'a'.replaceAll('a', () => text),
    'a string': (text) => 'a'.replaceAll('a', text),
    'a pattern': (text) => 'a'.replaceAll(/a/g, text),
    'an own method': (text) => 'a'.replaceAll({[Symbol.replace]: () => text}),
  },
  match: {
    'a pattern': (text) => text.match(/.*/)[0],
    'a pattern with an own exec': (text) => text.match(withOwnExec(/.*/))[0],
    'a global pattern': (text) => text.match(/.+/g)[0],
  },
  split: {
    'a pattern': (text) => text.split(/#/)[0],
  },
  slice: {'the whole text': (text) => text.slice(0)},
  substring: {'the whole text': (text) => text.substring(0)},
  substr: {'the whole text': (text) => text.substr(0)},
  repeat: {'once': (text) => text.repeat(1)},
  padStart: {'no padding': (text) => text.padStart(1)},
  padEnd: {'no padding': (text) => text.padEnd(1)},
};

const problems = [];
for (const [operation, calls] of Object.entries(METHODS)) {
  for (const [name, call] of Object.entries(calls)) {
    const text = String.tainted('a text of the page', 'one');
    for (let i = 0; i < 3; i++) {
      const result = call(text);
      assertEq(result, 'a text of the page', name);
      // A match by a pattern has a step of the pattern's exec in between.
      if (operations(result).replace('RegExp.prototype.exec<', '') !== `${operation}<one`) {
        problems.push(`${operation} with ${name}, result ${i}: ${operations(result)}`);
      }
    }
    if (operations(text) !== 'one') {
      problems.push(`${operation} with ${name}, the page's text: ${operations(text)}`);
    }
  }
}

// A template that is filled again and again from one value.
const data = {name: String.tainted('some value', 'one')};
for (let i = 0; i < 1000; i++) {
  '{{name}}'.replace(/\{\{(\w+)\}\}/g, (all, key) => data[key]);
}
if (data.name.taint[0].flow.length > 1) {
  problems.push(`a value of a template has ${data.name.taint[0].flow.length} steps`);
}

// An array that a method of the page gives stays as it is.
const own = [String.tainted('a text', 'one')];
for (let i = 0; i < 3; i++) {
  assertEq('a'.match({[Symbol.match]: () => own}), own);
  assertEq('a'.split({[Symbol.split]: () => own}), own);
}
if (operations(own[0]) !== 'one') {
  problems.push(`a text in an array of the page: ${operations(own[0])}`);
}

// A pattern can give one too. Its texts get a step (own-array-of-a-pattern.js),
// but a frozen array cannot take the copy.
const frozen = Object.freeze([String.tainted('a text', 'one')]);
assertEq('a'.match(Object.assign(/a/, {[Symbol.match]: () => frozen})), frozen);
if (operations(frozen[0]) !== 'one') {
  problems.push(`a text in a frozen array: ${operations(frozen[0])}`);
}

assertEq(problems.join('\n'), '');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
