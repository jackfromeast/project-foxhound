// |reftest| skip-if(!xulRuntime.shell) -- needs setInputObjectsEnabled
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The names that one input wrote have one flow in a text of JSON, and still have
// one after each step that the text takes as a whole. A script then gets the
// steps of a flow once and not for each range.

const flowsOf = text => new Set(text.taint.map(({flow}) => flow));

setInputObjectsEnabled(true);

// Each value has a path and so a flow of its own, the names have one together.
// The brace of each object has a hidden mark with another one. So behind a value
// at the end of an object there are two flows before the next name.
const VALUES = 50;
const call = text => text;
for (const row of ['{"a":1,"b":"c","d":[2]}', '{"a":1,"b":"c"}']) {
  const text = `[${Array(VALUES).fill(row)}]`;
  const written = JSON.stringify(JSON.parse(String.tainted(text, "location.search")));
  assertEq(written.taint.length >= 3 * VALUES, true);

  const reports = [];
  globalThis.dispatchEvent = ({info}) => reports.push(info);
  eval(written);
  delete globalThis.dispatchEvent;
  assertEq(reports.map(({sink}) => sink).join(), "eval");

  for (const [name, made] of Object.entries({
    "JSON.stringify": written,
    "a source": String.tainted(written, "localStorage.getItem"),
    "the report of a sink": reports[0].str,
    "a step of the whole": written.toUpperCase(),
    "a join": written + "x",
    "two steps": written.toUpperCase().toLowerCase(),
    "two calls": call(call(written)),
  })) {
    const way = `${name} of ${row}`;
    assertEq(flowsOf(made).size <= VALUES + 3, true, `${way}: ${flowsOf(made).size}`);
    assertEq(made.taint.every(({flow}) => flow.some(({source}) => source)), true, way);
  }
}

// Ranges of two flows do not get the steps of each other.
const two = String.tainted("a", "location.search") + "-" +
            String.tainted("b", "location.hash") + "-" +
            String.tainted("c", "window.name");
for (const made of [two.toUpperCase(), encodeURIComponent(two + " "), JSON.stringify(two)]) {
  assertEq(made.taint.map(({flow}) => flow.at(-1).operation).join(),
           "location.search,location.hash,window.name");
  assertEq(flowsOf(made).size, 3);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
