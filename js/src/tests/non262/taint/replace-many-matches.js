// A replace with many matches joins its result in parts. Its text and its taint
// are those of one join after the other, and its time does not grow with the
// square of the matches.

const input = (length, end = "") =>
  String.tainted("aab".repeat(length) + end, "location.hash");
const other = String.tainted("xy", "location.search");

const replaces = {
  "a text": [(s, r) => s.replace(/b/g, r), (s, r) => s.replaceAll("b", r)],
  "groups of a text": [(s, r) => s.replace(/(b)/g, r + "$1" + r)],
  "a function": [
    (s, r) => s.replace(/b/g, () => r),
    (s, r) => s.replace(/(b)/g, () => r),
    (s, r) => s.replaceAll("b", () => r),
  ],
  "an own RegExp": [
    (s, r) => {
      const own = /b/g;
      own.exec = function (text) {
        return RegExp.prototype.exec.call(this, text);
      };
      return s.replace(own, r);
    },
  ],
};

// Each character behind the source that it came from.
const marked = (text) => {
  const sources = new Array(text.length).fill("");
  for (const { begin, end, flow } of text.taint) {
    sources.fill(flow.at(-1).operation, begin, end);
  }
  return Array.from(text, (sign, i) => sources[i] + sign);
};

// The parts are put aside after 32 joins, when they have more than 64 ranges.
for (const matches of [1, 31, 32, 33, 63, 64, 65, 96, 97, 300]) {
  for (const text of [input(matches), input(matches, "a"), "aab".repeat(matches)]) {
    for (const replacement of ["-", other, other + "-" + other]) {
      const put = marked(replacement);
      const signs = marked(text);
      for (const [kind, ways] of Object.entries(replaces)) {
        const expected = signs.flatMap((sign) => {
          if (!sign.endsWith("b")) {
            return [sign];
          }
          return kind === "groups of a text" ? [...put, sign, ...put] : put;
        });
        for (const way of ways) {
          const message = `${kind}, ${matches} matches, ${way}`;
          assertEq(marked(way(text, replacement)).join(), expected.join(), message);
        }
      }
    }
  }
}

// As many joins of one text after the other take minutes and gigabytes. The list
// of all ranges takes long too, so only the end is looked at.
const long = input(40_000);
for (const way of Object.values(replaces).flat()) {
  const end = way(long, other).slice(-4);
  assertEq(end.taint.at(-1).end, 4, String(way));
  assertEq(end.taint.at(-1).flow.at(-1).operation, "location.search", String(way));
}
const ends = new Array(40_000).fill(other).toLocaleString().slice(-5);
assertEq(ends.taint.length, 2);

reportCompare(0, 0);
