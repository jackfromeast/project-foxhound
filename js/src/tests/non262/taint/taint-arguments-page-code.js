/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A string method calls the page's code as often on a tainted text as on an
// untainted one: the conversions of its arguments, and nothing of a callback
// or a RegExp that the method itself does not ask for.

const CASES = {
  slice: (text, argument) => text.slice(argument(1), argument(3)),
  substring: (text, argument) => text.substring(argument(1), argument(3)),
  substr: (text, argument) => text.substr(argument(1), argument(3)),
  repeat: (text, argument) => text.repeat(argument(2)),
  padStart: (text, argument) => text.padStart(argument(9), argument("x")),
  padEnd: (text, argument) => text.padEnd(argument(9), argument("x")),
  replace: (text, argument) => text.replace(argument("b"), argument("x")),
  replaceAll: (text, argument) => text.replaceAll(argument("b"), argument("x")),
  match: (text, argument) => text.match(argument("b")),
  replaceWithFunction: (text, argument, calls) => text.replace("b", watchedFunction(calls)),
  replaceRegExp: (text, argument, calls) => text.replace(watchedRegExp(calls), "x"),
  splitRegExp: (text, argument, calls) => text.split(watchedRegExp(calls)),
  replaceAllWithFunction: (text, argument, calls) => text.replaceAll("b", watchedFunction(calls)),
  replaceAllRegExp: (text, argument, calls) => text.replaceAll(watchedRegExp(calls, "g"), "x"),
  matchRegExp: (text, argument, calls) => text.match(watchedRegExp(calls)),
  replaceProxy: (text, argument, calls) => text.replace("b", new Proxy(() => "x", watchedTraps(calls))),
  replaceOwnMethod: (text, argument, calls) =>
    text.replace(new Proxy({[Symbol.replace]: () => String.tainted("x")}, watchedTraps(calls)), "x"),
};

function watchedTraps(calls) {
  return {get(target, key) { calls.push(String(key)); return target[key]; }};
}

function watchedFunction(calls) {
  return Object.assign(() => "x", {toString() { calls.push("function"); return ""; }});
}

function watchedRegExp(calls, flags = "") {
  return Object.defineProperty(new RegExp("b", flags), "source",
                               {get() { calls.push("source"); return "b"; }});
}

function callsOf(run, text) {
  const calls = [];
  const argument = value => ({[Symbol.toPrimitive](hint) { calls.push(hint); return value; }});
  run(text, argument, calls);
  return calls.join();
}

const wrong = Object.keys(CASES).filter(
  name => callsOf(CASES[name], String.tainted("abcd")) !== callsOf(CASES[name], "abcd"));
assertEq(wrong.join(), "");

// What the flow keeps of the arguments.

// Handing the text to this function adds a step, too.
function lastArguments(text) {
  return JSON.stringify(text.taint[0].flow.find(({operation}) => operation !== "function").arguments);
}

const text = () => String.tainted("abcd");
const upper = c => c.toUpperCase();
const object = value => ({toString: () => value, valueOf: () => value});

assertEq(lastArguments(text().slice(1, 3)), `["1","3"]`);
assertEq(lastArguments(text().slice("1")), `["1","undefined"]`);
assertEq(lastArguments(text().substring(1.5, null)), `["1.5","null"]`);
assertEq(lastArguments(text().substr(-2)), `["-2","undefined"]`);
assertEq(lastArguments(text().repeat(2)), `["2"]`);
assertEq(lastArguments(text().padStart(6, "-")), `["6","-"]`);
assertEq(lastArguments(text().padEnd(6)), `["6"," "]`);
assertEq(lastArguments(text().replace("b", "x")), `["b","x"]`);
assertEq(lastArguments(text().replace("z", upper)), `["z","c => c.toUpperCase()"]`);
assertEq(lastArguments(text().replace(/B/gi, "x")), `["/B/gi","x"]`);
assertEq(lastArguments(text().replace(/b/, upper)), `["/b/","c => c.toUpperCase()"]`);
assertEq(lastArguments(text().replaceAll("b", null)), `["b","null"]`);
assertEq(lastArguments(text().replaceAll(/[/]/g, "")), `["/[/]/g",""]`);
assertEq(lastArguments(text().match(/bc/)[0]), `["/bc/","bc","0"]`);
assertEq(lastArguments(text().match("c")[0]), `["c","c","0"]`);
assertEq(lastArguments(text().split(/c/)[1]), `["/c/","d","1"]`);

// An object gives the text that the method made of it, where it made one, else
// the value of a wrapper or its class.
assertEq(lastArguments(text().replace(object("b"), object("x"))), `["b","x"]`);
assertEq(lastArguments(text().replaceAll(["b"], new String("x"))), `["b","x"]`);
assertEq(lastArguments(text().slice(object(1))), `["[object Object]","undefined"]`);
assertEq(lastArguments(text().slice(new Number(1), new String("3"))), `["1","3"]`);
assertEq(lastArguments(text().replace(/b/, new String("x"))), `["/b/","x"]`);
assertEq(lastArguments(text().replace(/b/, ["x"])), `["/b/","[object Array]"]`);
assertEq(lastArguments(text().slice(new Proxy({}, {}))), `["[object Proxy]","undefined"]`);
assertEq(lastArguments(text().replace("b", new Proxy(upper, {}))),
         `["b","function () {\\n    [native code]\\n}"]`);

if (typeof reportCompare === "function")
  reportCompare(true, true);
