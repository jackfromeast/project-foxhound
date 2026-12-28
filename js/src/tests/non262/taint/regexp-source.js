/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The source of a pattern has the taint of the text that it was made of.

const marked = text => text.taint.map(({begin, end, flow}) =>
  `${text.slice(begin, end)}: ${flow.at(-1).operation}`).join(", ");
const input = text => String.tainted(text, "location.search");

function sources() {
  const query = input("fx+value");
  assertEq(marked(new RegExp(query).source), "fx+value: location.search");
  assertEq(marked(RegExp(query, "gi").source), "fx+value: location.search");
  assertEq(marked(new RegExp("^own " + query + "$").source),
           "fx+value: location.search");
  assertEq(marked(new RegExp({toString: () => query}).source),
           "fx+value: location.search");
  assertEq(marked(/own/.compile(query).source), "fx+value: location.search");

  // Also of a pattern that is made of a pattern.
  const pattern = new RegExp("own" + query, "g");
  assertEq(marked(new RegExp(pattern).source), "fx+value: location.search");
  assertEq(marked(new RegExp(pattern, "i").source),
           "fx+value: location.search");
  assertEq(marked(/x/.compile(pattern).source), "fx+value: location.search");
  pattern.lastIndex = 2;
  assertEq(pattern.compile(pattern), pattern);
  assertEq(marked(pattern.source), "fx+value: location.search");
  assertEq(`${pattern.flags} ${pattern.lastIndex}`, "g 0");
  assertEq(marked(new RegExp(pattern.source + "own").source),
           "fx+value: location.search");
  assertEq(marked(pattern.toString()), "fx+value: location.search");
  assertEq(marked(String(pattern)), "fx+value: location.search");

  // The same pattern of the page, also at the place of one with taint.
  assertEq(new RegExp("fx+value").source.taint.length, 0);
  assertEq(/fx+value/.source.taint.length, 0);
  assertEq(pattern.compile("own").source.taint.length, 0);
  assertEq(new RegExp().source.taint.length, 0);
  assertEq(new RegExp("").source, "(?:)");
  assertEq(new RegExp(undefined).source, "(?:)");
  assertEq(new RegExp(null).source, "null");
}

// What the engine writes for a character of the input is a part of it.
function escapes() {
  for (const [text, source] of [
    ["a/b", "a\\/b"],
    ["/", "\\/"],
    ["a\\/b", "a\\/b"],
    ["[/]/", "[/]\\/"],
    ["a\nb", "a\\nb"],
    ["a\\\nb", "a\\nb"],
    ["\r\u2028\u2029", "\\r\\u2028\\u2029"],
    ["\\\u2028x", "\\u2028x"],
    ["\u4e2d/\u2028", "\u4e2d\\/\\u2028"],
  ]) {
    const whole = new RegExp(input(text)).source;
    assertEq(whole, source);
    assertEq(marked(whole), `${source}: location.search`);
    const part = new RegExp("<" + input(text) + ">/").source;
    assertEq(part, `<${source}>\\/`);
    assertEq(marked(part), `${source}: location.search`);
    // A single character of the page before and behind each escape.
    const single = new RegExp("a/" + input("b") + "/\n").source;
    assertEq(marked(single), "b: location.search");
  }
}

// The pattern works as before, in each way in which the engine uses it.
function uses() {
  const pattern = new RegExp(input("(b)(?<name>c)"), "g");
  assertEq("abcabc".replace(pattern, "-"), "a-a-");
  assertEq("abcabc".match(pattern).join(), "bc,bc");
  assertEq([..."abcabc".matchAll(pattern)].length, 2);
  assertEq("abcabc".split(new RegExp(input("b"), "y")).join(), "a,ca,c");
  assertEq("abcabc".search(pattern), 1);
  assertEq(new RegExp(input("(b)(?<name>c)")).exec("abc").groups.name, "c");
  assertEq("abc".match(input("b")).index, 1);
  assertEq(pattern.flags, "g");
  for (const text of ["(", "[", "a**"]) {
    let error;
    try {
      new RegExp(input(text));
    } catch (e) {
      error = e;
    }
    assertEq(error instanceof SyntaxError, true);
  }
}

// The compiled form of a pattern is thrown away and made again of its source.
function garbage() {
  const pattern = new RegExp(input("b+c"));
  for (let round = 0; round < 3; round++) {
    if (typeof gc === "function") {
      gc();
    }
    assertEq(pattern.test("abbc"), true);
    assertEq(marked(pattern.source), "b+c: location.search");
  }
}

function elsewhere() {
  if (typeof newGlobal !== "function") {
    return;
  }
  for (const other of [newGlobal(), newGlobal({newCompartment: true})]) {
    other.text = input("fx");
    const pattern = other.eval("new RegExp(text + 'own')");
    const {get} = Object.getOwnPropertyDescriptor(RegExp.prototype, "source");
    assertEq(marked(get.call(pattern)), "fx: location.search");
    assertEq(marked(new RegExp(pattern).source), "fx: location.search");
    assertEq(pattern.test("a fxown"), true);
  }
}

function hotCode() {
  const patterns = [/own/, new RegExp(input("fx"))];
  let marks = 0;
  for (let i = 0; i < 3000; i++) {
    marks += patterns[i & 1].source.taint.length;
  }
  assertEq(marks, 1500);
}

// A clone, also one that is stored, has the taint in front of the source.
function clones() {
  const pattern = new RegExp("own/" + input("fx+"), "gi");
  for (const scope of ["SameProcess", "DifferentProcess",
                       "DifferentProcessForIndexedDB"]) {
    const copyOf = value =>
      deserialize(serialize(value, [], {scope}), {scope});
    const copy = copyOf(pattern);
    assertEq(copy.source, "own\\/fx+");
    assertEq(copy.flags, "gi");
    assertEq(copy.test("OWN/FXX"), true);
    assertEq(marked(copy.source), "fx+: location.search");
    assertEq(marked(copyOf(copyOf([copy]))[0].source), "fx+: location.search");
    const [twice, again, text] = copyOf([pattern, pattern, pattern.source]);
    assertEq(twice, again);
    assertEq(marked(text), "fx+: location.search");
    for (const own of [/own\/fx+/gi, new RegExp("")]) {
      assertEq(copyOf(own).source, own.source);
      assertEq(copyOf(own).source.taint.length, 0);
    }
    if (typeof newGlobal === "function") {
      const other = newGlobal({newCompartment: true});
      other.text = input("fx");
      assertEq(marked(copyOf(other.eval("new RegExp(text)")).source),
               "fx: location.search");
    }
  }

  // Taint behind the end of the source, and taint without a source.
  const scope = "DifferentProcess";
  const read = change => {
    const buffer = serialize(pattern, [], {scope});
    const words = new BigUint64Array(buffer.arraybuffer);
    change(words);
    buffer.arraybuffer = words.buffer;
    try {
      return deserialize(buffer, {scope}).source;
    } catch (error) {
      return String(error);
    }
  };
  const bounds = words => words.indexOf(7n << 32n | 4n);
  assertEq(read(() => {}), "own\\/fx+");
  assertEq(read(words => { words[bounds(words)] = 8n << 32n | 4n; }),
           "InternalError: bad serialized structured data (taint)");
  assertEq(read(words => { words[bounds(words) + 2] = 0n; }),
           "InternalError: bad serialized structured data (regexp)");
}

sources();
escapes();
if (typeof serialize === "function") {
  clones();
}
uses();
garbage();
elsewhere();
hotCode();

if (typeof reportCompare === "function")
  reportCompare(true, true);
