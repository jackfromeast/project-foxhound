// |reftest| fails -- a clone keeps the sources of its object, but not which of them is the one of the names

/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

setInputObjectsEnabled(true);
try {
  const object = {a: String.tainted("text", "localStorage.getItem")};
  object[String.tainted("view", "location.search")] = 1;
  const [, name] = Object.keys(deserialize(serialize(object)));
  assertEq(name, "view");
  assertEq(name.taint[0].flow.at(-1).operation, "location.search");
} finally {
  setInputObjectsEnabled(false);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
