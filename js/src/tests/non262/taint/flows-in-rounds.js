/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A page that reads a text, changes it and writes it back adds steps to its flow in
// every round, and so does a loop of its own code. A long flow is cut at a step that
// does not only move text: its first 8 and its newest 16 steps stay, each read that
// brings a further input, and of all others the last time that they ran.

const stepsOf = (text) => text.taint[0].flow.slice().reverse();
const namesOf = (text) => stepsOf(text).map(({operation}) => operation)
    .filter((operation) => operation !== 'function');
// The source of a read that is no input of an attacker.
const read = (text, source = 'element.attribute') => String.tainted(text, source);
const input = (text) => String.tainted(text, 'location.hash');

function theLoopIsBounded() {
  let text = input(' Value').trim().toLowerCase();
  const first = namesOf(text);
  let most = 0;
  for (let i = 0; i < 1000; i++) {
    text = read(text);
    text = i % 2 ? text.slice(0, -1) : text + 'z';
    if (i === 300) {
      text = read(text, 'window.name');
    }
    most = Math.max(most, text.taint[0].flow.length);
  }
  assertEq(text, 'value');
  assertEq(most > 24 && most < 64, true, `${most} steps`);
  const names = namesOf(text);
  assertEq(names.slice(0, first.length).join(), first.join(), 'the first steps');
  assertEq(names.filter((name) => name === 'window.name').length, 1, 'the other input');
  assertEq(names.at(-1), 'slice', 'the newest step');
}

// The same for code that no text goes out of, whatever its operands are.
function loopsOfCodeAlone() {
  const rounds = {
    'trim and join': (text) => text.trim() + ' ',
    'replace': (text, i) => text.replace(/n=\d+/, `n=${i}`),
    'replace of a text': (text, i) => text.replace(`n=${i - 1}`, `n=${i}`),
    'a copy by JSON': (text) => JSON.parse(JSON.stringify({text})).text,
    'encode and decode': (text) => decodeURIComponent(encodeURIComponent(text)),
    'padEnd': (text, i) => text.padEnd(20 + i % 7).slice(0, 14),
    'match': (text) => text.match(/^(.*)$/)[1],
  };
  for (const [name, round] of Object.entries(rounds)) {
    let text = input('a value, ') + 'n=0 ';
    for (let i = 1; i <= 500; i++) {
      text = round(text, i);
    }
    const names = namesOf(text);
    assertEq(names[0], 'location.hash', name);
    assertEq(text.taint[0].flow.length < 64, true, `${name}: ${text.taint[0].flow.length} steps`);
  }
}

// Only the node behind steps that are left out says so.
function theGapIsMarked() {
  // No round is like another one, so what stays are the first and the newest steps.
  let text = input('value');
  for (let i = 0; i < 12; i++) {
    text = read(text).replace(`{${i}}`, '');
  }
  assertEq(stepsOf(text).some(({gap}) => gap), false, 'a short flow');
  for (let i = 0; i < 30; i++) {
    text = read(text).replace(`{${i}}`, '');
  }
  const steps = stepsOf(text);
  const gaps = steps.flatMap(({gap}, i) => gap ? [i] : []);
  assertEq(gaps[0], 8, 'behind the first steps');
  assertEq(gaps.at(-1) <= steps.length - 16, true, 'none among the newest');
  if (typeof serialize === 'function') {
    const buffer = serialize(text);
    assertEq(JSON.stringify(deserialize(buffer).taint), JSON.stringify(text.taint, withoutNumbers), 'a clone');
  }
}

// Once a loop is found, each round gives the flow that the text had before it. A
// call with the text would be a step in the loop, so an object holds it.
function equalRoundsMakeNoStep() {
  const round = (text) => `${read(text)}\n`.trim().normalize();
  const told = ({text: {taint: [{flow}]}}) => flow.toReversed().map(({operation, gap}) => operation + (gap ? '!' : '')).join();
  const holder = {text: input('value')};
  const flows = new Set();
  for (let i = 0; i < 5000; i++) {
    holder.text = round(holder.text);
    if (i >= 4900) {
      flows.add(told(holder));
    }
  }
  assertEq(flows.size, 1);
  const steps = [...flows][0].split(',');
  assertEq(steps[0], 'location.hash');
  assertEq(steps.length < 49, true, `${steps.length} steps`);
  assertEq(steps.some((step) => step.endsWith('!')), true, 'a gap');
}

// Each time that the rounds change, a loop begins anew, and leaves steps.
function roundsThatChangeNowAndThen() {
  for (const every of [7, 10, 20, 50]) {
    let text = input(' value ');
    let most = 0;
    for (let i = 0; i < 3000; i++) {
      text = ` ${text}`.trim() + ' ';
      if (i % every === 0) {
        text = text.normalize('NFC');
      }
      if (i % (3 * every) === 1) {
        text = text.padEnd(8).trim() + ' ';
      }
      most = Math.max(most, text.taint[0].flow.length);
    }
    assertEq(most < 64, true, `${most} steps, another round every ${every}`);
  }
}

// Steps at places of their own all stay, however many there are.
function noStepIsLostWholly() {
  const calls = Array.from({length: 90}, (_, i) => i % 3 ? 'toUpperCase' : 'toLowerCase');
  const round = new Function('text', 'read',
      `text = read(text);\n${calls.map((call) => `text = text.${call}();`).join('\n')}\nreturn text;`);
  let text = input('value');
  const places = () => new Set(stepsOf(text).filter(({operation}) => calls.includes(operation))
      .map(({operation, location}) => `${operation} ${location.line}`));
  for (let i = 0; i < 30; i++) {
    text = round(text, read);
  }
  assertEq(places().size, calls.length);
  assertEq(text.taint[0].flow.length < 3 * calls.length, true, `${text.taint[0].flow.length} steps`);
  assertEq(stepsOf(text)[0].operation, 'location.hash');
}

// A long way that is no loop is left whole, also when the text is used again.
function aLongWayStaysWhole() {
  const round = new Function('text', `${'text = text.toUpperCase();\ntext = text.toLowerCase();\n'.repeat(60)}return text;`);
  const text = round(input('value'));
  for (const used of [text, text.trim(), read(text), read(text).trim(), text.trim().slice(1)]) {
    const steps = stepsOf(used);
    assertEq(steps.filter(({operation}) => /Case$/.test(operation)).length, 120);
    assertEq(steps.some(({gap}) => gap), false);
  }
}

// The brace in the text of an object has the flow of the names as well, behind the
// one of the text and out of its sight. A cut keeps both.
function theNamesOfAnObject() {
  setInputObjectsEnabled(true);
  // A name without a mark gets the flow of the brace.
  const nameByBrace = (text) => Object.keys(JSON.parse(text[0] + '"other":1}'))[0];
  for (const pass of [(text) => text, (text) => read(text)]) {
    let text = input('{"name":{"inner":"value"}}');
    for (let i = 0; i < 60; i++) {
      text = JSON.stringify(JSON.parse(pass(text))).toWellFormed().trim().normalize();
    }
    assertEq(text, '{"name":{"inner":"value"}}');
    const {name} = JSON.parse(text);
    for (const part of [Object.keys(JSON.parse(text))[0], nameByBrace(text), Object.keys(name)[0], name.inner]) {
      const names = namesOf(part);
      assertEq(names[0], 'location.hash', part);
      for (const step of ['JSON.parse', 'JSON.stringify', 'trim', 'normalize']) {
        assertEq(names.includes(step), true, `${part}: ${step}`);
      }
      assertEq(names.length < 64, true, `${part}: ${names.length} steps`);
      assertEq(stepsOf(part).some(({gap}) => gap), true, part);
    }
  }
  // The parser of a helper comes again, also for the text in quotes, so all goes up
  // to where the names begin. The next step tells of it.
  const parse = (text) => JSON.parse(text);
  let text = input('{"name":1}');
  for (let i = 0; i < 40; i++) {
    text = text.replace(`{${i}}`, '');
  }
  text = JSON.stringify(parse(text));
  for (let i = 0; i < 20; i++) {
    text = parse(JSON.stringify(text)).replace(`{${i}}`, '');
  }
  const steps = stepsOf(nameByBrace(text));
  assertEq(steps[0].operation, 'location.hash');
  assertEq(steps.length < 64, true, `${steps.length} steps`);
  const before = steps.findIndex(({operation}) => operation === 'JSON.stringify');
  assertEq(steps[before].gap, true, `step ${before}`);
  setInputObjectsEnabled(false);
}

// A helper reads all keys of a store at one place, and each key stays. The operand
// is the text here, where a browser has the key. The first steps stay anyway, and
// rounds that are all the same are cut in another way.
function eachKeyOfAStore() {
  const load = (text) => String.tainted(text, 'localStorage.getItem');
  let text = input('a');
  for (let i = 0; i < 10; i++) {
    text = text.normalize('NFC');
  }
  text = load(load(text) + 'b') + 'c';
  for (let i = 0; i < 200; i++) {
    text = load(text).replace(`{${i}}`, '');
  }
  const reads = stepsOf(text).filter(({operation}) => operation === 'localStorage.getItem');
  assertEq([...new Set(reads.map((read) => read.arguments[0]))].join(), 'a,ab,abc');
  assertEq(stepsOf(text).length < 64, true, `${stepsOf(text).length} steps`);
}

// An escaper that splits and joins keeps each of its replacements, and a call the
// function that it ran, also when a loop follows.
function eachReplacementOfAnEscaper() {
  let text = input('&<"#a value');
  for (let i = 0; i < 10; i++) {
    text = text.normalize('NFC');
  }
  for (const [from, to] of [['&', '&amp;'], ['<', '&lt;'], ['"', '&quot;']]) {
    text = text.split(from).join(to);
  }
  const first = (t) => t.trim(), second = (t) => t.trim();
  for (const run of [first, second]) {
    text = run(text);
  }
  for (let i = 0; i < 200; i++) {
    text = text.replace(`{${i}}`, '').split('#').join('+');
  }
  const steps = text.taint.at(-1).flow.slice().reverse();
  const operandsOf = (name) => new Set(steps.filter(({operation}) => operation === name).map((step) => step.arguments[0]));
  assertEq([...operandsOf('split')].join(''), '&<"#');
  assertEq([...operandsOf('Array.join')].join(' '), '&amp; &lt; &quot; +');
  assertEq([...operandsOf('function')].filter((name) => /first|second/.test(name)).length, 2);
  assertEq(steps.length < 72, true, `${steps.length} steps`);
}

// What stays are 24 steps and one for each other place in a round. A flow is cut
// at the latest when it is two and a half times as long, whatever a round has.
function noFlowIsLonger() {
  const methods = ['trim()', 'normalize()', 'toUpperCase()', 'toLowerCase()', 'slice(0)', 'concat("")', 'replace(/z/, "")'];
  for (let steps = 1; steps <= 90; steps += steps < 30 ? 1 : 12) {
    const lines = Array.from({length: steps}, (_, i) => `text = text.${methods[i % methods.length]};`);
    const round = new Function('texts', `let {text} = texts;\n${lines.join('\n')}\ntexts.text = text;`);
    const texts = {text: input('a value')};
    let most = 0;
    for (let i = 0; i < 1500 / steps; i++) {
      round(texts);
      most = Math.max(most, texts.text.taint[0].flow.length);
    }
    assertEq(most <= 2.5 * (24 + steps), true, `${most} steps, ${steps} in a round`);
    assertEq(namesOf(texts.text)[0], 'location.hash');
  }
}

// Texts share their nodes, so a cut changes no other text.
function othersKeepTheirFlow() {
  let text = input('value');
  const kept = [];
  for (let i = 0; i < 100; i++) {
    text = read(text).toUpperCase().toLowerCase();
    kept.push([text, namesOf(text).join()]);
  }
  // The next round passes the text to a function, which is a step of its own.
  kept.forEach(([text, names], i) => assertEq(namesOf(text).join(), names, `round ${i}`));
}

theLoopIsBounded();
loopsOfCodeAlone();
theGapIsMarked();
equalRoundsMakeNoStep();
roundsThatChangeNowAndThen();
noStepIsLostWholly();
aLongWayStaysWhole();
if (typeof setInputObjectsEnabled === 'function') {
  theNamesOfAnObject();
}
eachKeyOfAStore();
eachReplacementOfAnEscaper();
noFlowIsLonger();
othersKeepTheirFlow();

if (typeof reportCompare === 'function')
  reportCompare(true, true);
