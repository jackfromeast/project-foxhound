/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A step of a flow is what the page did with the text. replace, match and split
// run a pattern by themselves, so their results show the method and no exec, and
// so do those of matchAll.
// exec has its own step, also when the page calls it from within a replace. What a
// function in replace gets has the step of the replace, since that is what cut it
// out, and it may never come back into the result.

const input = () => String.tainted('fx-value-x', 'location.hash');
// The text with its ranges and the steps of each. Neighbours with the same steps
// count as one range, since a call leaves a step only in code that is not
// optimized.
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
const SOURCE = 'location.hash';
const EXEC = `${SOURCE}>RegExp.prototype.exec`;

// What a function gets from a replace, and what comes out of it.
function given(replace) {
  const texts = [];
  const result = replace((...args) => {
    const groups = args.at(-1);
    texts.push(...args.filter((arg, i) => typeof arg === 'string' && i < args.findIndex(Number.isInteger)));
    if (typeof groups === 'object') {
      texts.push(...Object.values(groups));
    }
    return args[0];
  });
  return [...texts, result].map(steps).join(' | ');
}
const own = /v(a)/;
own.exec = RegExp.prototype.exec;
const ownWithName = /v(?<n>a)/;
ownWithName.exec = own.exec;
const REPLACE = `${SOURCE}>replace`;
const pair = `va 0-2 ${REPLACE} | a 0-1 ${REPLACE}`;
// The function gives the match back, which goes through the replace again.
const whole = `fx-value-x 0-3 ${REPLACE},3-5 ${REPLACE}>replace,5-10 ${REPLACE}`;
const CASES = {
  'replace by a function': [() => given((f) => input().replace(/v(a)/, f)), `${pair} | ${whole}`],
  'the same with g': [() => given((f) => input().replace(/v(a)/g, f)), `${pair} | ${whole}`],
  'the same without a group': [() => given((f) => input().replace(/va/, f)), `va 0-2 ${REPLACE} | ${whole}`],
  'the same with g and without a group': [() => given((f) => input().replace(/va/g, f)), `va 0-2 ${REPLACE} | ${whole}`],
  'the same with a name': [() => given((f) => input().replace(/v(?<n>a)/, f)), `${pair} | a 0-1 ${REPLACE} | ${whole}`],
  'the same with a name and g': [() => given((f) => input().replace(/v(?<n>a)/g, f)), `${pair} | a 0-1 ${REPLACE} | ${whole}`],
  'a name with an exec of its own': [() => given((f) => input().replace(ownWithName, f)), `${pair} | a 0-1 ${REPLACE} | ${whole}`],
  'the same with an exec of its own': [() => given((f) => input().replace(own, f)), `${pair} | ${whole}`],
  'replaceAll by a function': [() => given((f) => input().replaceAll(/v(a)/g, f)), `${pair} | ${whole}`.replaceAll('>replace', '>replaceAll')],
  'replaceAll by a function, without a group': [() => given((f) => input().replaceAll(/va/g, f)), `va 0-2 ${REPLACE} | ${whole}`.replaceAll('>replace', '>replaceAll')],
  'replace by a sign': [() => steps(input().replace(/v(a)/, '$1')), `fx-alue-x 0-9 ${SOURCE}>replace`],
  'replace by the name of a group': [() => steps(input().replace(/v(?<n>a)/, '$<n>')), `fx-alue-x 0-9 ${SOURCE}>replace`],
  'match': [() => input().match(/v(a)/).map(steps).join(' | '), `va 0-2 ${SOURCE}>match | a 0-1 ${SOURCE}>match`],
  'match with g': [() => input().match(/v(a)/g).map(steps).join(' | '), `va 0-2 ${SOURCE}>match`],
  'match with a name': [() => {
    const match = input().match(/v(?<n>a)(?<none>z)?/d);
    assertEq(match.groups.none, undefined);
    assertEq(Object.keys(match.groups).join(), 'n,none');
    assertEq(match.indices.groups.n.join(), '4,5');
    return [match[1], match.groups.n].map(steps).join(' | ');
  }, `a 0-1 ${SOURCE}>match | a 0-1 ${SOURCE}>match`],
  'match by a text': [() => input().match('v(a)').map(steps).join(' | '), `va 0-2 ${SOURCE}>match | a 0-1 ${SOURCE}>match`],
  'match with an exec of its own': [() => input().match(own).map(steps).join(' | '), `va 0-2 ${SOURCE}>match | a 0-1 ${SOURCE}>match`],
  'match by Reflect.apply': [() => Reflect.apply(String.prototype.match, input(), [/v(a)/]).map(steps).join(' | '),
                             `va 0-2 ${SOURCE}>match | a 0-1 ${SOURCE}>match`],
  'match in a map': [() => [/v(a)/].map(String.prototype.match, input())[0].map(steps).join(' | '),
                     `va 0-2 ${SOURCE}>match | a 0-1 ${SOURCE}>match`],
  'split with a group': [() => input().split(/-(v)/).map(steps).join(' | '),
                         `fx 0-2 ${SOURCE}>split | v 0-1 ${SOURCE}>split | alue-x 0-6 ${SOURCE}>split`],
  'exec': [() => /v(?<n>a)/.exec(input()).map(steps).join(' | '), `va 0-2 ${EXEC} | a 0-1 ${EXEC}`],
  'the names of exec': [() => steps(/v(?<n>a)/.exec(input()).groups.n), `a 0-1 ${EXEC}`],
  'matchAll': [() => Array.from(input().matchAll(/v(a)/g), ([, text]) => steps(text)).join(), `a 0-1 ${SOURCE}>matchAll`],
  'the names of matchAll': [() => {
    const texts = [];
    for (const {groups} of input().matchAll(/(?<n>[ax])/g)) {
      texts.push(steps(groups.n));
    }
    return texts.join(' | ');
  }, ['x', 'a', 'x'].map((text) => `${text} 0-1 ${SOURCE}>matchAll`).join(' | ')],
  'matchAll by a text': [() => steps(input().matchAll('v').next().value[0]), `v 0-1 ${SOURCE}>matchAll`],
  'exec within a replace': [() => {
    let text;
    input().replace(/val/, (match) => { [text] = /a/.exec(match); return ''; });
    return steps(text);
  }, `a 0-1 ${REPLACE}>RegExp.prototype.exec`],
  'an exec of the page that calls the one of the engine': [() => {
    const pattern = /v(a)/;
    pattern.exec = function (text) { return RegExp.prototype.exec.call(this, text); };
    return input().match(pattern).map(steps).join(' | ');
  }, `va 0-2 ${EXEC}>match | a 0-1 ${EXEC}>match`],
};

// A pattern that is no RegExp of this compartment, whose symbols still lead to
// the methods of the engine.
const inner = /-(v)/;
const FOREIGN = {
  'a proxy': new Proxy(inner, {get: (target, key) => {
    const value = target[key];
    return typeof value === 'function' ? value.bind(target) : value;
  }}),
  'an object with the symbols': {
    flags: '', lastIndex: 0, exec: (text) => inner.exec(text), 
    constructor: {[Symbol.species]: function (pattern, flags) { return new RegExp(inner.source, flags); }},
    [Symbol.match]: RegExp.prototype[Symbol.match], [Symbol.split]: RegExp.prototype[Symbol.split],
  },
};
if (typeof newGlobal === 'function') {
  FOREIGN['another compartment'] = newGlobal({newCompartment: true}).eval('/-(v)/');
  FOREIGN['another realm'] = newGlobal({sameCompartmentAs: globalThis}).eval('/-(v)/');
}
for (const [name, pattern] of Object.entries(FOREIGN)) {
  // The exec of this object is a function of the page, which calls exec.
  const exec = name === 'an object with the symbols' ? EXEC : SOURCE;
  CASES[`match by ${name}`] = [() => input().match(pattern).map(steps).join(' | '), `-v 0-2 ${exec}>match | v 0-1 ${exec}>match`];
  CASES[`split by ${name}`] = [() => Array.from(input().split(pattern), steps).join(' | '),
                               `fx 0-2 ${SOURCE}>split | v 0-1 ${SOURCE}>split | alue-x 0-6 ${SOURCE}>split`];
  if (pattern[Symbol.replace]) {
    CASES[`replace by ${name}`] = [() => given((f) => input().replace(pattern, f)),
        `-v 0-2 ${REPLACE} | v 0-1 ${REPLACE} | fx-value-x 0-2 ${REPLACE},2-4 ${REPLACE}>replace,4-10 ${REPLACE}`];
  }
}
// What a method of the page gives is the page's, and has no step.
const kept = [input()];
const ofThePage = {[Symbol.match]: () => kept, [Symbol.split]: () => kept};
CASES['a method of the page'] = [() => [...'x'.match(ofThePage), ...'x'.split(ofThePage)].map(steps).join(' | '), `fx-value-x 0-10 ${SOURCE} | fx-value-x 0-10 ${SOURCE}`];

// A direct call of the symbol has the step of exec, as it has with a group.
const DIRECT = `va 0-2 ${EXEC}`;
CASES['Symbol.replace by a function'] = [() => {
  const texts = [];
  for (const pattern of [/va/, /va/g, /v(a)/, /v(a)/g]) {
    pattern[Symbol.replace](input(), (match) => { texts.push(steps(match)); return ''; });
  }
  return texts.join(' | ');
}, [DIRECT, DIRECT, DIRECT, DIRECT].join(' | ')];

// The arguments of the step: the pattern, the text and the number of the group.
{
  const seen = [];
  const note = (...texts) => {
    for (const text of texts.slice(0, texts.findIndex(Number.isInteger))) {
      seen.push(text.taint[0].flow.find(({operation}) => operation.startsWith('replace')).arguments.join());
    }
  };
  input().replace(/v(a)/, note);
  input().replace(/v(a)/g, note);
  input().replace(/va/, note);
  input().replace(/va/g, note);
  assertEq(seen.join(' '), 'v(a),va,0 v(a),a,1 v(a),va,0 v(a),a,1 va,va,0 va,va,0');
}

const problems = [];
for (const [name, [run, expected]] of Object.entries(CASES)) {
  // At first and when the code is hot.
  for (const rounds of [1, 500]) {
    let result;
    for (let i = 0; i < rounds; i++) {
      result = run();
    }
    if (result !== expected) {
      problems.push(`${name}, ${rounds} times: ${result}, not ${expected}`);
    }
  }
}
assertEq(problems.join('\n'), '');

// Texts without taint have the same groups.
const {groups} = 'fx-value'.match(/v(?<n>a)/);
assertEq(JSON.stringify(groups), '{"n":"a"}');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
