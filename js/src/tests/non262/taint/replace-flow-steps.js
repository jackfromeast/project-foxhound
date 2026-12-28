// |reftest| fails -- replace joins its result with +=, and each join adds a step to every range before it (RegExpGlobalReplaceOpt.h.js, ConcatStrings in StringType.cpp)
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A replace is one operation of the page, so it adds the same few steps to a
// flow whether it finds one match or a hundred, and none of them is a join,
// which the page did not make.

const REPLACES = {
  text: text => text.replace(/_/g, " "),
  callback: text => text.replace(/_/g, () => " "),
  group: text => text.replace(/(_)/g, "-$1-"),
  first: text => text.replace(/_/, " "),
  literal: text => text.replaceAll("_", () => " "),
};

function joinsIn(replace, matches) {
  const text = String.tainted("a_".repeat(matches), "location.search");
  return replace(text).taint[0].flow.filter(step => step.operation === "concat").length;
}

const joins = Object.entries(REPLACES).map(
  ([name, replace]) => `${name} ${joinsIn(replace, 1)} ${joinsIn(replace, 100)}`);
assertEq(joins.join(), "text 0 0,callback 0 0,group 0 0,first 0 0,literal 0 0");

if (typeof reportCompare === "function")
  reportCompare(true, true);
