// |reftest| skip-if(!xulRuntime.shell) -- needs parseModule
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A module asks once for each other module, however its name is tainted.

const hash = (text) => String.tainted(text, "location.hash");
const name = (text) => String.tainted(text, "window.name");
const requests = (code) => parseModule(code).requestedModules.map(
    ({moduleRequest: {specifier, moduleType}}) => `${specifier} ${moduleType}`).join();

assertEq(requests(`import {a} from "one"; import "one"; import {b} from "${hash("one")}"; import "${name("one")}"; export * from "${hash("one")}"; export {c} from "two"; export {d} from "${hash("two")}";`),
         "one js,two js");
assertEq(requests(`import a from "one" with {type: "json"}; import b from "one" with {type: "${hash("json")}"}; import c from "${name("one")}" with {"${hash("type")}": "${name("json")}"};`),
         "one json");
assertThrowsInstanceOf(() => parseModule(`import a from "one" with {type: "json", "${hash("type")}": "json"};`), SyntaxError);

if (typeof reportCompare === "function")
  reportCompare(true, true);
