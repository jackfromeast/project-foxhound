/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Each literal has the taint of its own characters in the code, whatever other
// literals and names there are.

const tainted = (text, source = "location.hash") => String.tainted(text, source);
const marksOf = (texts) => texts.map(({taint}) => taint.map(({begin, end, flow}) =>
    `${begin}-${end} ${flow.at(-1).operation}`).join() || "none").join(" | ");
// Not at the start, since code that begins with a bracket is read as JSON.
const marks = (...words) => marksOf((0, eval)(`0, ["${words.join('", "')}"]`));

const INPUT = "0-8 location.hash";
assertEq(marks("homepage", "homepage"), "none | none");
assertEq(marks(tainted("homepage"), "homepage"), `${INPUT} | none`);
assertEq(marks("homepage", tainted("homepage")), `none | ${INPUT}`);
assertEq(marks("homepage", tainted("homepage"), "homepage", tainted("homepage")),
         `none | ${INPUT} | none | ${INPUT}`);
assertEq(marks(tainted("homepage"), tainted("homepage", "window.name")), `${INPUT} | 0-8 window.name`);
assertEq(marks(`${tainted("home")}page`, `home${tainted("page")}`),
         "0-4 location.hash | 4-8 location.hash");
// A short text, one that the engine knows, an empty one and one of two bytes.
for (const text of ["a", "ab", "length", "\u4e2d\u4e2d\u4e2d"]) {
  const input = `0-${text.length} location.hash`;
  assertEq(marks(text, tainted(text), text), `none | ${input} | none`, text);
  assertEq(marks(tainted(text), text), `${input} | none`, text);
}
assertEq(marks("", tainted("a"), ""), "none | 0-1 location.hash | none");

// Names with the characters of a literal, before it and behind it.
for (const name of ["homepage", "\u4e2d\u4e2d", "length", "a"]) {
  const literal = `"${tainted(name)}"`;
  const input = `0-${name.length} location.hash`;
  assertEq(marksOf([(0, eval)(`({${name}: 1, value: ${literal}})`).value]), input, name);
  assertEq(marksOf([(0, eval)(`({value: ${literal}, ${name}: 1})`).value]), input, name);
  assertEq(marksOf([(0, eval)(`(function (${name}) { return ${literal}; })(1)`)]), input, name);
  assertEq(marksOf([(0, eval)(`(function () { const own = ${literal}; const ${name} = own; return ${name}; })()`)]), input, name);
  // A literal that is a name is the same name as one without taint.
  assertEq((0, eval)(`({${literal}: 1, ${name}: 2}).${name}`), 2, name);
  assertEq((0, eval)(`({${name}: 1})[${literal}]`), 1, name);
  assertEq((0, eval)(`(class { static ${literal}() { return 3; } }).${name}()`), 3, name);
  assertEq((0, eval)(`(({${literal}: own}) => own)({${name}: 4})`), 4, name);
  assertEq((0, eval)(`(() => { switch ("${name}") { case ${literal}: return 5; } })()`), 5, name);
}

// Many different inputs, each with its own place.
const count = 300;
const code = Array.from({length: count}, (_, i) =>
    `"${i % 3 ? tainted("text") : "text"}"`).join(", ");
const all = (0, eval)(`0, [${code}]`);
assertEq(all.length, count);
assertEq(all.every(({taint}, i) => taint.length === (i % 3 ? 1 : 0)), true);

// A member that is read by its name takes nothing from the literals with the
// same characters.
assertEq(marksOf((0, eval)(tainted(`0, [({homepage: 1})["homepage"], "homepage"].slice(1)`))), INPUT);

// The raw text of a template has the taint of its own characters, also where the
// cooked one differs or where there is none.
const rawTexts = (template) => (0, eval)(`((strings) => strings.raw)\`${template}\``);
const raw = (template) => marksOf(rawTexts(template));
assertEq(raw("homepage"), "none");
assertEq(raw(tainted("homepage")), INPUT);
assertEq(raw(`a${tainted("home")}b\${1}${tainted("page")}`), "1-5 location.hash | 0-4 location.hash");
assertEq(raw(`\\n${tainted("\\x41")}\u{1F600}${tainted("\u4e2d")}`), "2-6 location.hash,8-9 location.hash");
assertEq(rawTexts(`a\r\n${tainted("b\r")}${tainted("\nc", "window.name")}`)[0], "a\nb\nc");
assertEq(raw(`a\r\n${tainted("b\r")}${tainted("\nc", "window.name")}`), "2-4 location.hash,4-5 window.name");
assertEq(raw(`\\unicode${tainted("one")}`), "8-11 location.hash");
const whole = (template) => marksOf([(0, eval)(`String.raw\`${template}\``)]);
assertEq(whole("<b>homepage</b>"), "none");
assertEq(whole(`<b>${tainted("homepage")}</b>`), "3-11 location.hash");
assertEq(whole(`${tainted("home")}\${"-"}${tainted("page")}`), "0-4 location.hash,5-9 location.hash");

// Many inputs with the same characters. When each literal is compared with all
// others, this takes minutes.
const many = (0, eval)(`0, [${Array.from({length: 40000}, () => `"${tainted("text")}"`).join()}]`);
assertEq(many.length, 40000);
assertEq(many.every(({taint}) => taint.length === 1), true);

// Code whose ranges are no places in it means the same.
{
  const literals = `0, ["homepage", "home\\x70age", "homepage", String.raw\`home\\x70age\r\n\`, ({"homepage": "x"}).homepage]`;
  const names = `var {"homepage": own} = {homepage: "homepage"}; own + ("use strict", "homepage")`;
  for (const code of [literals, names]) {
    const expected = String((0, eval)(code));
    for (const [place, misplaced] of misplacedTaints(code)) {
      assertEq(String((0, eval)(misplaced)), expected, place);
      assertEq(String(new Function("code", "return eval(code)")(misplaced)), expected, place);
    }
  }
}

// Copies of a stencil keep each text at its index, though not its taint.
if (typeof compileToStencilXDR === "function") {
  const texts = `globalThis.answer = ["one", "${tainted("one")}", "two", "${tainted("one", "window.name")}", "one", "three", (() => "one" + "four")()];`;
  evalStencilXDR(compileToStencilXDR(texts));
  assertEq(answer.join(), "one,one,two,one,one,three,onefour");
}
if (typeof cacheEntry === "function") {
  const entry = cacheEntry(`globalThis.answer = (function () { return ["one", "${tainted("one")}", "two", "${tainted("three")}", "three"]; })();`);
  evaluate(entry, {saveBytecodeWithDelazifications: true});
  assertEq(answer.join(), "one,one,two,three,three");
  answer = null;
  evaluate(entry, {loadBytecode: true});
  assertEq(answer.join(), "one,one,two,three,three");
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
