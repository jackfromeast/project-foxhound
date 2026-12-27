// |reftest| skip-if(!xulRuntime.shell) -- needs setInputObjectsEnabled
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The names that an input wrote have their taint in a JSON text, and JSON.parse
// finds each of them there. Only the brace of an object that an input wrote as a
// whole tells of that, and nobody but JSON.parse sees it.

const input = (text, source = "location.search") => String.tainted(text, source);
const marked = text => text.taint.map(({begin, end, flow}) =>
  `${text.slice(begin, end)}: ${flow.map(step => step.operation)
    .filter(operation => operation !== "function").join(" < ")}`).join(", ");
const sourcesOf = text => text.taint.map(({begin, end, flow}) =>
  `${text.slice(begin, end)}: ${flow.at(-1).operation}`).join(", ");
const named = value => Object.fromEntries([[input("name"), value]]);
const names = object => Object.keys(object).map(marked).join(" | ");
const NAME = "name: JSON.stringify < location.search";

function namesInTheText() {
  const text = JSON.stringify(named("a text of the page"));
  assertEq(text, '{"name":"a text of the page"}');
  assertEq(marked(text), NAME);
  // The same in each way to write one, also for the names of the page.
  const object = {own: 1, ...named(2)};
  for (const [way, made] of Object.entries({
    "a call": JSON.stringify(object),
    "an indent": JSON.stringify(object, null, 2),
    "a function": JSON.stringify(object, (_, value) => value),
    "a list of names": JSON.stringify(object, ["own", "name"]),
    "toJSON": JSON.stringify({toJSON: () => object}),
    "a list": JSON.stringify([object]),
    "in another": JSON.stringify({object}),
  })) {
    assertEq(marked(made), NAME, way);
  }
  assertEq(marked(JSON.stringify(named(named(1)))), `${NAME}, ${NAME}`);
  assertEq(marked(JSON.stringify(named(input("value")))),
           `${NAME}, value: JSON.stringify < location.search`);
  assertEq(sourcesOf(JSON.stringify({
    ["x" + input("a") + input("b", "location.hash")]: 1,
    [input('"\n')]: 1,
    [input("7")]: 1,
  })), "7: location.search, a: location.search, b: location.hash, " +
       '\\"\\n: location.search');
}

function theBrace() {
  // An input wrote this object, with names or without.
  const parsed = JSON.parse(input('{"a":1}'));
  parsed.own = 2;
  const text = JSON.stringify(parsed);
  assertEq(text.slice(0, 2).taint.length, 0);
  assertEq(marked(text).replaceAll(/: [^,]*/g, ""), "a, own");
  const empty = JSON.stringify(JSON.parse(input("{}")));
  for (const made of [empty, empty + "own", "[" + empty + "]",
                      encodeURIComponent(empty), empty.replace("}", " }"),
                      JSON.stringify([empty]),
                      JSON.stringify([JSON.parse(input("{}"))], null, 2)]) {
    assertEq(marked(made), "", made);
  }
  // Whoever writes the brace himself has written an input.
  assertEq(marked(input("{") + '"a":1}'), "{: concat < location.search");
  return empty;
}

function namesOfTheCopy() {
  const copy = object => JSON.parse(JSON.stringify(object));
  const wanted = "name: Object.keys < JSON.parse < JSON.stringify < location.search";
  assertEq(names(copy(named(1))), wanted);
  assertEq(names(copy({own: 1, ...named(1), other: 2})), ` | ${wanted} | `);
  assertEq(names(copy([named(1), named(2)])[1]), wanted);
  assertEq(names(copy({own: named(1)})), "");
  assertEq(names(copy({own: named(1)}).own), wanted);
  // Each object, name and part tells its own input.
  const hash = Object.fromEntries([[input("b", "location.hash"), 1]]);
  const HASH = "b: Object.keys < JSON.parse < JSON.stringify < location.hash";
  assertEq(copy([hash, named(1), {own: 1}]).map(names).join(" / "),
           `${HASH} / ${wanted} / `);
  assertEq(names(copy({...hash, own: 1, ...named(1)})), `${HASH} |  | ${wanted}`);
  const part = input("p", "location.pathname") + "-" + input("q");
  const [name] = Object.keys(copy({[part]: 1}));
  assertEq(sourcesOf(name), "p: location.pathname, q: location.search");
  assertEq(names(copy(copy(named(1)))).endsWith(" < location.search"), true);

  // A text that an input wrote has the step for each of its names, too.
  assertEq(names(JSON.parse(input('{"a":1,"b!":{"c":1}}'))),
           "a: Object.keys < JSON.parse < location.search | " +
           "b!: Object.keys < JSON.parse < location.search");
  assertEq(names(JSON.parse(input('{"a":1}'), (_, value) => value)),
           "a: Object.keys < JSON.parse < location.search");

  // Through all that keeps the text.
  const text = JSON.stringify(named(1));
  for (const [way, copied] of Object.entries({
    "a join": '{"own":' + text + "}",
    "an address": decodeURIComponent(encodeURIComponent(`{"own":${text}}`)),
    "a clone": deserialize(serialize(`{"own":${text}}`)),
    "a text in a text": JSON.stringify({own: JSON.parse(text)}),
    "a reviver": JSON.stringify(JSON.parse(`{"own":${text}}`, (_, value) => value)),
  })) {
    const outer = JSON.parse(copied);
    assertEq(names(outer), "", way);
    assertEq(Object.keys(outer.own)[0].taint[0].flow.at(-1).operation,
             "location.search", way);
  }

  // A text that the page joins itself.
  const joined = JSON.parse('{"own":[{"' + input("x") + '":{"' +
    input("y\\u0021", "location.hash") + '":{},"own":1},"own":2}],"last":3}');
  const sources = object => Object.keys(object).map(key =>
    `${key}: ${key.taint[0]?.flow.at(-1).operation ?? "none"}`).join(", ");
  assertEq(sources(joined), "own: none, last: none");
  assertEq(sources(joined.own[0]), "x: location.search, own: none");
  assertEq(sources(joined.own[0].x), "y!: location.hash, own: none");
}

// All names of a text share one step, and those with the same steps before it
// also the flow.
function oneStepForAllNames() {
  const [a, b] = [input("a"), input("b", "location.hash")];
  const rows = Array.from({length: 40}, () => ({[a]: 1, own: 1, [b]: 1}));
  const all = [];
  for (const row of JSON.parse(JSON.stringify(rows))) {
    for (const name in row) {
      all.push(name);
    }
  }
  const text = all.join("");
  assertEq(text.taint.length, 80);
  assertEq(text.taint[0].flow.map(step => step.operation).join(" < "),
           "Array.join < for...in < JSON.parse < JSON.stringify < location.search");
  // Two sources, and the four steps, of which each loop is one.
  const {nodes, operations} = countTaintNodes(text);
  assertEq(operations, 2 + 1 + 1 + 40 + 1);
  assertEq(nodes, 2 * (1 + 1 + 1 + 40 + 40));
}

function copyOfAWholeObject(empty) {
  // Which names it can have is known without one, and holds for later ones.
  for (const copy of [JSON.parse(empty), JSON.parse('{"own":' + empty + "}").own,
                      JSON.parse(JSON.parse(JSON.stringify({empty})).empty)]) {
    assertEq(isInputObject(copy), true);
    copy.later = 1;
    assertEq(names(copy).endsWith(" < location.search"), true);
  }
  const outer = JSON.parse('{"own":' + empty + "}");
  assertEq(isInputObject(outer), false);
}

function recordsOfTheText(empty) {
  setInputComparisonsEnabled(true);
  setInputLookupsEnabled(true);
  setInputRecording(true);
  const counts = [empty, JSON.stringify(named(1))].map(text => {
    text === "own";
    text.includes("name");
    ({own: 1})[text];
    new Map([["own", 1]]).get(text);
    return drainInputRecords().length;
  });
  setInputRecording(false);
  setInputLookupsEnabled(false);
  setInputComparisonsEnabled(false);
  assertEq(counts[0], 0);
  assertEq(counts[1] > 0, true);

  // An object that holds the text holds no input.
  assertEq(isInputObject({empty}), false);
}

// The engine reads a text that is evaluated as JSON when it can. An object of a
// literal has no mark either way.
function evaluatedTexts() {
  for (const code of [input('({"a":1})'), '({"' + input("a") + '":1})']) {
    assertEq(isInputObject((0, eval)(code)), false);
  }
}

setInputObjectsEnabled(true);
try {
  namesInTheText();
  const empty = theBrace();
  namesOfTheCopy();
  oneStepForAllNames();
  copyOfAWholeObject(empty);
  recordsOfTheText(empty);
  evaluatedTexts();
} finally {
  setInputRecording(false);
  setInputObjectsEnabled(false);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
