// |reftest| skip-if(!xulRuntime.shell) -- needs setTaintRanges
// An operation that hands on ranges which are no places in its text makes a
// text without them. A build with assertions stops there and is not asked.

const MARKED = String.tainted("x", "location.hash");
const [{flow}] = MARKED.taint;
const plain = (chars) => `${chars}#`.slice(0, -1);

function misplaced(chars, ...places) {
  const text = plain(chars);
  setTaintRanges(text, places, MARKED);
  return text;
}

const CASES = [
  ["in its text", [[1, 3], [4, 6]], [[1, 3], [4, 6]]],
  ["across the end", [[1, 50]], [[1, 6]]],
  ["behind the end", [[1, 2], [6, 9]], [[1, 2]]],
  ["far behind the end", [[4294967280, 4294967284]], []],
  ["empty", [[1, 1], [2, 3]], [[2, 3]]],
  ["overlapping", [[0, 3], [1, 5]], [[0, 3], [3, 5]]],
  ["out of order", [[2, 3], [0, 1], [4, 5]], [[2, 3], [4, 5]]],
];

// A page can write any places to a text, and only those that fit it are left. An
// engine with assertions has to take them as well.
const written = (text, places) => {
  text.taint = places.map(([begin, end]) => ({begin, end, flow}));
  return JSON.stringify(text.taint.map(({begin, end}) => [begin, end]));
};
const WRITTEN = [
  ...CASES,
  ["turned around", [[3, 1], [4, 5]], [[4, 5]]],
  ["at the last place there is", [[4294967295, 4294967295]], []],
  ["negative", [[-3, 2]], []],
  ["one text in three ways", [[0, 6], [0, 6], [2, 9]], [[0, 6]]],
];
for (const [name, places, expected] of WRITTEN) {
  assertEq(written(plain("abcdef"), places), JSON.stringify(expected), `written: ${name}`);
  const joined = plain("abcdefghijklm") + plain("nopqrstuvwxyz");
  assertEq(JSON.parse(written(joined, places)).every(([begin, end]) => begin < end && end <= 26), true, `written to a join: ${name}`);
  const all = joined + joined;
  assertEq(all.taint.every(({begin, end}, i) => begin < end && end <= 52 && begin >= (all.taint[i - 1]?.end ?? 0)), true, `joined: ${name}`);
}
// What fits none of the text leaves the ranges as they are, like a value that is
// no list of ranges.
const kept = String.tainted("abc", "location.hash");
assertEq(written(kept, [[5, 9]]), "[[0,3]]");
// A list can say that it is longer than any other.
kept.taint = [{begin: 0, end: 1, flow: new Array(4294967295)}];
assertEq(kept.taint[0].end, 3);

if (typeof getBuildConfiguration !== "function" || !getBuildConfiguration("debug")) {
  // Neighbours with one flow can become one range, so the characters count.
  const characters = (ranges) => [..."abcdef"].map((_, i) => Number(ranges.some(([begin, end]) => begin <= i && i < end))).join("");
  for (const [name, places, expected] of CASES) {
    const {taint} = misplaced("abcdef", ...places).toLowerCase();
    assertEq(characters(taint.map(({begin, end}) => [begin, end])), characters(expected), name);
  }
  // Also where a new text takes the ranges over.
  const WAYS = {
    "a join": (s) => s + "gh",
    "a join behind another text": (s) => "gh" + s,
    "a template": (s) => `g${s}h`,
    "Array.join": (s) => [s, "gh"].join("-"),
    "slice": (s) => s.slice(0, 4),
    "toUpperCase": (s) => s.toUpperCase(),
  };
  for (const [name, make] of Object.entries(WAYS)) {
    const text = make(misplaced("abcdef", [1, 50]));
    assertEq(text.taint.length > 0, true, name);
    assertEq(text.taint.every(({begin, end}) => begin < end && end <= text.length), true, name);
  }
}

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
