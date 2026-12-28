// An operation that hands on ranges which are no places in its text makes a
// text without them. A build with assertions stops there and is not asked.

const flow = String.tainted("x", "location.hash").taint[0].flow;

function misplaced(chars, ...places) {
  const text = `${chars}#`.slice(0, -1);
  text.taint = places.map(([begin, end]) => ({begin, end, flow}));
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

if (typeof getBuildConfiguration !== "function" || !getBuildConfiguration("debug")) {
  for (const [name, places, expected] of CASES) {
    const {taint} = misplaced("abcdef", ...places).toLowerCase();
    assertEq(JSON.stringify(taint.map(({begin, end}) => [begin, end])), JSON.stringify(expected), name);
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
