// |reftest| skip-if(!xulRuntime.shell)
// The engine remembers where a place of code stands in its source. A script that
// the collector freed can leave its address to another one, and that one has
// places of its own.

const input = String.tainted("own", "location.hash");

// Functions with equal code, each at a line and a column of its own.
function placeAt(line, column) {
  const code = `${"\n".repeat(line - 1)}${" ".repeat(column)}text => text + "-"`;
  const { location } = eval(code)(input).taint[0].flow[0];
  return `${location.line}:${location.pos}`;
}

const first = placeAt(1, 0).split(":").map(Number);
for (let round = 0; round < 20; round++) {
  for (let i = 1; i <= 100; i++) {
    const line = 1 + ((round + i) % 7);
    const column = (round * 31 + i) % 90;
    const expected = `${first[0] + line - 1}:${first[1] + column}`;
    assertEq(placeAt(line, column), expected, `round ${round}, function ${i}`);
  }
  round % 2 ? gc() : gc(undefined, "shrinking");
}

// The same function, whose code the collector gives up in between.
function joined(text) {
  return text + "-";
}
const place = () => JSON.stringify(joined(input).taint[0].flow[0].location);
const before = place();
for (let i = 0; i < 5; i++) {
  gc(undefined, "shrinking");
  assertEq(place(), before);
}

reportCompare(0, 0);
