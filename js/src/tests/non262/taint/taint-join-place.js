// |reftest| skip-if(!xulRuntime.shell)
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// The step of a join has the place of the join, also in optimised code. A join
// is no call there, so its frame shows the last place at which the code can be
// left, which is the same one for all joins of a stretch without calls.

const input = text => String.tainted(text, "location.search");
const placesOf = ({text}) => text.taint[0].flow.toReversed().filter(
    step => step.operation === "concat").map(
    step => `${step.location.line}:${step.location.pos}`);

function link(url, title, text) {
  let html = '<a href="' + url;
  html = html + '" title="';
  html = html + title;
  html = html + '" rel="x">';
  html = html + text;
  html = html + "</a>";
  return html;
}
const joined = (a, b) => a + b;
const inlined = (a, b, c) => joined(joined("<" + a, b), c) + ">";
const oneLine = (a, b, c) => "[" + a + "](" + b + ")" + c;
const sixty = new Function("a", Array(60).fill("a = a + '.';").join("\n") +
                                "\nreturn a;");

// The two joins next to one operand of an expression share a place.
for (const [join, joins, places] of [[link, 6, 6], [inlined, 4, 3],
                                     [oneLine, 5, 3], [sixty, 60, 60]]) {
  const run = () => placesOf({text: join(input("a"), "b", "c")});
  const first = run();
  assertEq(first.length, joins, join.name);
  assertEq(new Set(first).size, places, join.name);
  for (let i = 0; i < 20000; i++) {
    join("a" + i % 9, "b" + i % 7, "c" + i % 5);
  }
  assertEq(run().join(), first.join(), `${join.name}, optimised`);
}

if (typeof reportCompare === "function")
  reportCompare(true, true);
