// A step of a flow keeps the first 128 characters of each operand, and
// arguments_cut has the indexes of those that are longer.

const LIMIT = 128;
const SIDE = 2;

// The string comes wrapped, since a call adds a step to the flow of a tainted
// argument.
function lastStep({s}) {
  return s.taint[0].flow[0];
}

function assertCut({step, texts, cut}, what) {
  texts.forEach((text, i) => {
    assertEq(step.arguments[i], text.slice(0, LIMIT), `${what}: operand ${i}`);
  });
  assertEq("arguments_cut" in step, cut.length > 0, `${what}: has the field`);
  assertEq(String(step.arguments_cut ?? ""), String(cut), `${what}: cut operands`);
}

function atTheLimitTest() {
  const text = "a".repeat(LIMIT);
  assertCut({step: lastStep({s: taint(text) + "x"}), texts: [text, "x"], cut: []},
            "128 characters");
}

function aboveTheLimitTest() {
  const text = "a".repeat(LIMIT + 1);
  assertCut({step: lastStep({s: taint(text) + "x"}), texts: [text, "x"], cut: [0]},
            "129 characters on the left");
  assertCut({step: lastStep({s: taint("x") + text}), texts: ["x", text], cut: [1]},
            "129 characters on the right");
  const both = lastStep({s: taint(text) + text});
  assertCut({step: both, texts: [text, text], cut: [0, 1]}, "both operands");
  assertEq(both.arguments[SIDE].startsWith("tainted:"), true,
           "the operand behind a cut one is whole");
}

function otherCharactersTest() {
  const wide = "\u2603".repeat(LIMIT + 1);
  assertCut({step: lastStep({s: taint(wide) + "x"}), texts: [wide, "x"], cut: [0]},
            "two-byte characters");
  const step = lastStep({s: taint(String.fromCharCode(0)) + "x"});
  assertEq("arguments_cut" in step, false, "a null character");
}

// A source keeps the whole text of the arguments behind its own.
function wholeOperandTest() {
  const long = "b".repeat(1000);
  const [source] = String.tainted("abc", "a source", long).taint[0].flow;
  assertEq(source.arguments[1], long, "the whole operand");
  assertEq("arguments_cut" in source, false, "is not cut");
}

function cloneTest() {
  const text = "a".repeat(LIMIT + 1);
  const s = deserialize(serialize(taint(text) + "x"));
  assertCut({step: lastStep({s}), texts: [text, "x"], cut: [0]}, "a clone");
}

// The name of a function is cut at the same length, without a mark.
function functionNameTest() {
  const name = "f".repeat(LIMIT + 1);
  const join = new Function(`return function ${name}(s) { return s + "x"; }`)();
  const step = lastStep({s: join(taint("abc"))});
  assertEq(step.location.function, name.slice(0, LIMIT));
}

runTaintTest(atTheLimitTest);
runTaintTest(aboveTheLimitTest);
runTaintTest(otherCharactersTest);
runTaintTest(wholeOperandTest);
if (typeof serialize === "function") {
  runTaintTest(cloneTest);
}
runTaintTest(functionNameTest);

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
