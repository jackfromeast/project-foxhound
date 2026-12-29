// A `return;` is a block of its own, also when the function has a lexical scope
// and the operations of the block are those of the end of the function. The end
// itself, which no code of the page stands for, is none.

const g = newGlobal({newCompartment: true});
const dbg = new Debugger(g);
dbg.collectCoverageInfo = true;

// The source of each block that begins at a statement, and how often it ran.
function blocksOf(source, call, name = "f") {
  let whole;
  dbg.onNewScript = script => { whole = script; };
  g.eval(source + "\n" + call);
  drainJobQueue();
  const script = whole.getChildScripts().find(s => s.displayName === name);
  const flat = script.getBlocksCoverage(false, true);
  return script.getBlocksCoverage(false).map((block, i) => {
    assertEq(flat[4 * i], block.offset);
    assertEq(flat[4 * i + 2], block.count);
    return [source.slice(block.columnNumber - 1), block.count];
  });
}

function countOf(source, call, text, name) {
  const found = blocksOf(source, call, name).filter(([s]) => s.startsWith(text));
  assertEq(found.length, 1, `${text} in ${source}`);
  return found[0][1];
}

for (const kind of ["var", "let", "const"]) {
  const source = `function f(x) { if (x) return; ${kind} y = x + 1; g = y; }`;
  assertEq(countOf(source, "f(1); f(2); f(0);", "return;"), 2);
  assertEq(countOf(source, "f(0);", "return;"), 0);
}

const guards = [
  "function f(x) { if (x) { return; } const y = x + 1; g = y; }",
  "function f(x) { if (x) return undefined; const y = x + 1; g = y; }",
  "function f(x) { if (x) return; const y = x + 1; g = () => y; }",
  "function f(x) { if (x) return; class Y {} g = Y; }",
  "const f = x => { if (x) return; const y = x + 1; g = y; };",
  "function f(x) { if (!x) { g = 1; } else return; const y = x + 1; g = y; }",
  "function f(x) { switch (x) { case 1: return; default: g = 1; } const y = x; }",
  "async function f(x) { if (x) return; const y = x + 1; g = y; }",
  "class B {}; class f extends B { constructor(x) { super(); if (x) return; const y = 1; g = y; } }",
];
for (const source of guards) {
  const call = source.startsWith("class") ? "new f(1);" : "f(1);";
  assertEq(countOf(`{ ${source} }`, "", "return") , 0, source);
  assertEq(countOf(`{ ${source} ${call} }`, "", "return"), 1, source);
}

// What the compiler puts at the end is no block, whether it is reached or not.
for (const source of [
  "function f(x) { const y = x + 1; if (y > 5) g = y; }",
  "function f(x) { const y = x + 1; if (y > 5) { g = y; } return; }",
  "function f(x) { if (x) return; else return; const y = 1; }",
  "function f(x) { for (const y of [x]) { if (y) return; g = y; } }",
  "async function f(x) { const y = x + 1; if (y > 5) { g = y; } }",
  "async function f(x) { if (x) return; await x; }",
  "const f = async x => { if (x > 5) throw x; };",
]) {
  for (const [text] of blocksOf(source, "f(1); f(7)?.catch(() => {});")) {
    assertEq(text.startsWith("}"), false, source);
  }
}

// An empty function has one.
assertEq(JSON.stringify(blocksOf("function f() {}", "f();")), '[["}",1]]');
assertEq(blocksOf("async function f() {}", "f();").length, 1);

// The end of the last statement can stand in one block with what settles the
// promise. Then the block stays, and tells that the statement never ended.
for (const [source, call, counts] of [
  ["async function f(x) { g = x ? 1 : 2; }", "f(1);", "1,1,0,1"],
  ["async function f() { g = await Promise.reject(1); }", "f().catch(() => {});", "1,1,1,0"],
]) {
  assertEq(blocksOf(source, call).map(([, count]) => count).join(), counts, source);
}
