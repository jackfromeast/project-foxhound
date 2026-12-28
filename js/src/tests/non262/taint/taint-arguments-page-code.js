// |reftest| fails -- the operation of a flow converts its arguments once more, for its record (taint_addTaintOperation_native in SelfHosting.cpp)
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
};

function watchedFunction(calls) {
  return Object.assign(() => "x", {toString() { calls.push("function"); return ""; }});
}

function watchedRegExp(calls) {
  return Object.defineProperty(/b/, "source", {get() { calls.push("source"); return "b"; }});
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

if (typeof reportCompare === "function")
  reportCompare(true, true);
