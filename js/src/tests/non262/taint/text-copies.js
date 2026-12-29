// A method that gives its own text back records its operation on a copy. The
// text itself, and the shared one-character texts, keep the taint they had.
function assertOwnCopy(name, method) {
  const text = randomTaintedString();
  const result = method(text);
  assertEq(result, text, name);
  assertLastTaintOperationEquals(result, name);
  assertNotHasTaintOperation(text, name);
}

assertOwnCopy('replace', (text) => text.replace('\u0001', 'x'));
assertOwnCopy('replace', (text) => text.replace('\u0001', () => 'x'));
assertOwnCopy('replace', (text) => text.replace(/\u0001/, 'x'));
assertOwnCopy('replaceAll', (text) => text.replaceAll('\u0001', 'x'));
assertOwnCopy('replaceAll', (text) => text.replaceAll('\u0001'.repeat(text.length + 1), 'x'));
assertOwnCopy('padStart', (text) => text.padStart(text.length));
assertOwnCopy('padEnd', (text) => text.padEnd(text.length));
assertOwnCopy('repeat', (text) => text.repeat(1));

// Code that has only seen texts without taint records the operation of the first
// one with taint, and gives none to the plain texts after it.
const hotMethods = {
  slice: (text) => text.slice(1),
  substring: (text) => text.substring(1),
  substr: (text) => text.substr(1),
  replace: (text) => text.replace('b', 'c'),
  replaceAll: (text) => text.replaceAll('b', 'c'),
  padStart: (text) => text.padStart(12),
  padEnd: (text) => text.padEnd(12),
  repeat: (text) => text.repeat(2),
  trim: (text) => text.trim(),
  trimStart: (text) => text.trimStart(),
  trimEnd: (text) => text.trimEnd(),
};
for (const [name, method] of Object.entries(hotMethods)) {
  for (let i = 0; i < 2000; i++) {
    method(` abc ${i & 7} `);
  }
  const text = ` ${String.tainted('abcabc')} `;
  for (let i = 0; i < 30; i++) {
    const result = method(text);
    assertEq(result.taint.length > 0, true, name);
    assertEq(result.taint[0].flow[0].operation, name);
    assertEq(method(` abc ${i & 7} `).taint.length, 0, name);
  }
  assertNotHasTaintOperation(text, name);
}

// A tainted text gives its characters with taint, one without none, also when
// both have the same characters.
const plain = 'ab\u{1F600}';
const mixed = String.tainted(plain) + plain;
for (let i = 0; i < 2; i++) {
  assertEq([...mixed].map((c) => c.taint.length).join(), '1,1,1,0,0,0');
  assertEq([...plain].map((c) => c.taint.length).join(), '0,0,0');
  assertEq(mixed.split('').map((c) => c.taint.length).join(), '1,1,1,1,0,0,0,0');
  assertEq(plain.split('').map((c) => c.taint.length).join(), '0,0,0,0');
}
assertEq([...mixed].join(''), plain + plain);

// A part without taint of a split text gets no operation, and both ways through
// a split give the same parts.
const list = 'a-' + String.tainted('b-c') + '-d';
for (const parts of [list.split('-'), list.split('-', 9), list.split(/-/)]) {
  assertEq(parts.join('|'), 'a|b|c|d');
  assertEq(parts.map((part) => part.taint.length).join(), '0,1,1,0');
  assertEq(parts[1].taint[0].flow.some((step) => step.operation === 'split'), true);
}
assertEq('a-b'.split('-').every((part) => part.taint.length === 0), true);

// replaceAll takes the taint of the text, of the replacement and of neither.
const mark = String.tainted('x');
assertEq('a-b-c'.replaceAll('-', '_').taint.length, 0);
assertEq('a-b-c'.replaceAll('-', mark).taint.map((r) => `${r.begin}-${r.end}`).join(), '1-2,3-4');
assertEq(String.tainted('a-b-c').replaceAll('-', '_').taint.map((r) => `${r.begin}-${r.end}`).join(), '0-1,2-3,4-5');

if (typeof reportCompare === 'function')
  reportCompare(true, true);
