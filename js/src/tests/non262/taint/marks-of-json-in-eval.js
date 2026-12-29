/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Foxhound: eval parses JSON without compiling it, also in round brackets. The
// marks stay on their characters.

const indirectEval = eval;
const directEval = code => eval(code);
const marked = text => text.taint.map(({begin, end}) => text.slice(begin, end)).join("|");

function marksStayOnTheirCharacters() {
  for (const run of [directEval, indirectEval]) {
    for (const plain of ["value", "\u4e2d\u6587 value"]) {
      const text = String.tainted(plain);
      const json = `{"a":"<${text}>","b":["${text}","own"],"${text}":"own${text}"}`;
      for (const read of [
        () => run(`(${json})`),
        () => run(`[${json}]`)[0],
        () => run(`(${json});`),
        () => JSON.parse(json),
      ]) {
        const object = read();
        assertEq(marked(object.a), plain, `${read}`);
        assertEq(marked(object.b[0]), plain, `${read}`);
        assertEq(marked(object.b[1]), "", `${read}`);
        assertEq(marked(object[plain]), plain, `${read}`);
      }
      assertEq(marked(run(`("${text}")`)), plain);
      assertEq(marked(run(`("own${text}")`)), plain);
    }
  }
}

runTaintTest(marksStayOnTheirCharacters);

if (typeof reportCompare === "function")
  reportCompare(true, true);
