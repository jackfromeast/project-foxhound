// |reftest| skip-if(!xulRuntime.shell) -- needs wasmTextToBinary
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The place of an operation has the name of the function that ran it, also when
// that is one of WebAssembly.

const input = text => String.tainted(text, "location.hash");
const native = method => Function.prototype.call.bind(method);
const utf8 = text => Array.from(unescape(encodeURIComponent(text)), c => c.charCodeAt(0));

/** A function of WebAssembly with the |name|, in bytes, that calls |target|. */
function wasmCaller(target, name, count) {
  const params = `(param${" externref".repeat(count)}) (result externref)`;
  const gets = Array.from({length: count}, (_, i) => `(local.get ${i})`).join(" ");
  const module = wasmTextToBinary(`(module
    (import "m" "target" (func ${params}))
    (func (export "run") ${params} ${gets} (call 0)))`);
  const leb = n => n < 128 ? [n] : [(n & 127) | 128, ...leb(n >> 7)];
  const sized = bytes => [...leb(bytes.length), ...bytes];
  // The section "name" with the names of functions (1): one, that of function 1.
  const section = [...sized(utf8("name")), 1, ...sized([1, 1, ...sized(name)])];
  const bytes = new Uint8Array([...module, 0, ...sized(section)]);
  return new WebAssembly.Instance(new WebAssembly.Module(bytes), {m: {target}}).exports.run;
}

const LONG = "a name of many characters ".repeat(10);
const NAMES = [
  ["ascii", utf8("ascii")],
  ["m\u00fcller", utf8("m\u00fcller")],
  ["\u540d\u524d\ud83d\ude00", utf8("\u540d\u524d\ud83d\ude00")],
  [LONG.slice(0, 128), utf8(LONG)],
  ["\u540d".repeat(128), utf8("\u540d".repeat(200))],
  ["", []],
];

const CALLS = [
  ["escape", escape, ["a value & more <b> of a long text"], "a%20value%20%26%20more%20%3Cb%3E%20of%20a%20long%20text"],
  ["trim", native(String.prototype.trim), ["  a value with a long rest of it  "], "a value with a long rest of it"],
  ["concat", native(String.prototype.concat), ["a value with a long rest", " and another one"], "a value with a long rest and another one"],
  ["split", native(String.prototype.split), ["one text, another long text, the rest of it", ", "], "one text,another long text,the rest of it"],
  ["toUpperCase", native(String.prototype.toUpperCase), ["a value with a long rest of it"], "A VALUE WITH A LONG REST OF IT"],
];

// A read tells such a function among its callers.
function checkCallers() {
  const read = () => { new FakeDOMObject().doFoo("x"); };
  setInputRecording(true, 1);
  for (const [name, bytes] of NAMES) {
    wasmCaller(read, bytes, 0)();
    const callers = drainInputRecords().map(record => record.callers[0]);
    assertEq(callers.length, 1, name);
    // The shell keeps one byte of each unit.
    if (/^[\0-\xff]*$/.test(name)) {
      assertEq(callers[0].slice(0, callers[0].indexOf("@")), name);
    }
  }
  setInputRecording(false);
}

function runAll() {
  for (const [name, bytes] of NAMES) {
    for (const [operation, target, texts, expected] of CALLS) {
      const run = wasmCaller(target, bytes, texts.length);
      const what = `${operation} in a function of ${bytes.length} bytes`;
      const result = run(...texts.map(input));
      assertEq(String(result), expected, what);
      for (const text of Array.isArray(result) ? result : [result]) {
        for (const {flow} of text.taint) {
          assertEq(flow[0].operation, operation, what);
          assertEq(flow[0].location.function, name, what);
          assertEq(flow[0].location.filename.length > 0, true, what);
          assertEq(flow.at(-1).operation, "location.hash", what);
        }
        assertEq(text.taint.length > 0, true, what);
      }
    }
  }
}

if (typeof WebAssembly === "object") {
  runAll();
  checkCallers();
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
