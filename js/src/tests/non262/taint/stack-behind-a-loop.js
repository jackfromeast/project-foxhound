// |reftest| skip-if(!xulRuntime.shell) -- needs callFunctionWithAsyncStack
// A loop goes on in compiled code, which has an activation of its own, while the
// one below keeps the stack of who registered the function. The stack of a taint
// report has that part all the same. Those that a page asks for stay as they are in
// Firefox, where it is missing. Run this under every tier configuration:
// jstests.py --jitflags=all non262/taint

const ROUNDS = [0, 1, 5, 10, 11, 100, 3000];
let stackOfReport = null;
let isCut = null;
globalThis.dispatchEvent = ({info}) => { stackOfReport = info.stack; isCut = info.stack_cut; };

function sink() {
  foxhound_sink(String.tainted("fxstack", "location.hash"), "innerHTML");
}

// The names of a stack, and the reason in front of each part that was before. Some
// tiers resume a generator by a function of their own.
function namesOf(stack) {
  const names = [];
  for (let frame = stack; frame; frame = frame.parent ?? frame.asyncParent) {
    if (frame.functionDisplayName === "InterpretGeneratorResume") {
      continue;
    }
    names.push(`${frame.asyncCause ? `${frame.asyncCause}*` : ""}${frame.functionDisplayName ?? "global"}`);
  }
  return names.join();
}

// Each is new code, which runs in the interpreter first.
const newFunction = (code, ...args) => new Function("sink", "saveStack", `return ${code}`)(sink, saveStack, ...args);

function registers() {
  return saveStack();
}
const registered = registers();

const run = (code, stack = registered) => {
  stackOfReport = null;
  callFunctionWithAsyncStack(newFunction(code), stack, "timer");
  assertEq(isCut, undefined);
  return namesOf(stackOfReport);
};
const BEHIND = "timer*registers,global";

for (const rounds of ROUNDS) {
  const loop = `for (let i = 0; i < ${rounds}; i++) {}`;
  const what = `${rounds} rounds`;
  assertEq(run(`function listener() { ${loop} sink(); }`), `sink,listener,${BEHIND}`, `${what} in front of the sink`);
  assertEq(run(`function listener() { for (let i = 0; i <= ${rounds}; i++) { if (i == ${rounds}) { sink(); } } }`),
           `sink,listener,${BEHIND}`, `${what} around the sink`);
  assertEq(run(`function listener() { ${loop} (function inner() { ${loop} [1].forEach(function each() { ${loop} sink(); }); })(); }`),
           `sink,each,forEach,inner,listener,${BEHIND}`, `${what} in each of three functions`);
  assertEq(run(`function listener() { (function inner() { ${loop} sink(); })(); }`),
           `sink,inner,listener,${BEHIND}`, `${what} in a function that the listener calls`);
  assertEq(run(`function listener() { (function* inner() { ${loop} yield; ${loop} sink(); })().next(); ${loop} [...(function* inner() { ${loop} yield 1; ${loop} sink(); })()]; }`),
           `sink,inner,next,listener,${BEHIND}`, `${what} in a generator`);

  // A function that somebody calls has its real callers, and no part from before
  // unless the browser says that it counts more than they do.
  const caller = (explicit) => {
    const listener = newFunction(`function listener() { ${loop} sink(); }`);
    stackOfReport = null;
    (function calls() { bindToAsyncStack(listener, {stack: registered, cause: "promise", explicit})(); })();
    return namesOf(stackOfReport);
  };
  assertEq(caller(true), "sink,listener,promise*registers,global", `${what}, a part that counts more than the callers`);
  assertEq(caller(false).startsWith("sink,listener,calls,caller,"), true, `${what}, callers that count more`);

  // One registers the next one.
  let second = null;
  const first = newFunction(`function first() { ${loop} return (function registersToo() { return saveStack(); })(); }`);
  callFunctionWithAsyncStack(() => { second = first(); }, registered, "timer");
  assertEq(run(`function listener() { ${loop} sink(); }`, second).startsWith("sink,listener,timer*registersToo,first,"), true, `${what}, two of them`);
}

// A stack of the page before a report is the same as behind it, and so is the text
// that Error gives.
for (const rounds of ROUNDS) {
  const stacks = newFunction(`function listener(out) {
    for (let i = 0; i < ${rounds}; i++) {}
    for (const report of [() => {}, sink, sink]) { report(); out.push([saveStack(), new Error().stack]); }
  }`);
  const out = [];
  callFunctionWithAsyncStack(() => stacks(out), registered, "timer");
  const [before, ...behind] = out.map(([stack, text]) => `${namesOf(stack)} ${text}`);
  behind.forEach((text, i) => assertEq(text, before, `${rounds} rounds, behind report ${i + 1}`));
}

// A listener of another realm, and WebAssembly between the listener and the sink.
for (const rounds of ROUNDS) {
  const loop = `for (let i = 0; i < ${rounds}; i++) {}`;
  for (const options of [{sameCompartmentAs: globalThis}, {newCompartment: true}]) {
    const other = newGlobal(options);
    other.sink = sink;
    stackOfReport = null;
    callFunctionWithAsyncStack(other.eval(`(function listener() { ${loop} sink(); })`), registered, "timer");
    assertEq(namesOf(stackOfReport), `sink,listener,${BEHIND}`, `${rounds} rounds, ${JSON.stringify(Object.keys(options))}`);
  }
  if (typeof wasmTextToBinary === "function") {
    const code = wasmTextToBinary(`(module (import "m" "sink" (func $sink)) (func (export "run") call $sink))`);
    const {run: runWasm} = new WebAssembly.Instance(new WebAssembly.Module(code), {m: {sink}}).exports;
    stackOfReport = null;
    const listener = newFunction(`function listener() { ${loop} listener.run(); }`);
    listener.run = runWasm;
    callFunctionWithAsyncStack(listener, registered, "timer");
    assertEq(/^sink,[^,]*,listener,timer\*registers,global$/.test(namesOf(stackOfReport)), true, `${rounds} rounds, WebAssembly: ${namesOf(stackOfReport)}`);
  }
}

// A report looks for the part behind at most 500 frames, so that a deep recursion
// with a sink at each level stays fast. One that gave up says so, and one whose
// listener has nothing behind it does not.
{
  const recurses = (rounds, depth) => newFunction(`function listener() {
    for (let i = 0; i < ${rounds}; i++) {}
    (function deep(n) { n ? deep(n - 1) : sink(); })(${depth});
  }`);
  callFunctionWithAsyncStack(recurses(100, 490), registered, "timer");
  assertEq(isCut, undefined);
  assertEq(namesOf(stackOfReport).endsWith(`,deep,listener,${BEHIND}`), true);

  callFunctionWithAsyncStack(recurses(100, 600), registered, "timer");
  assertEq(isCut === true || namesOf(stackOfReport).endsWith(BEHIND), true, "one that lacks the part says so");
  assertEq(namesOf(stackOfReport).startsWith("sink,deep,deep,"), true);

  recurses(100, 600)();
  assertEq(isCut, undefined, "a function that nobody registered");
}

// The code of a debugger that stopped in such a function: the same.
{
  const other = newGlobal({newCompartment: true});
  other.eval("void String.prototype");
  other.dispatchEvent = globalThis.dispatchEvent;
  const debug = new Debugger(other);
  debug.onDebuggerStatement = frame => { frame.eval(`foxhound_sink(String.tainted("fxstack", "location.hash"), "innerHTML")`); };
  callFunctionWithAsyncStack(other.eval("(function listener() { for (let i = 0; i < 100; i++) {} debugger; })"), registered, "timer");
  assertEq(isCut === true || namesOf(stackOfReport).endsWith(BEHIND), true, "one in a debugger says so");
}

// The same frames are one object, as in other stacks, so many reports of a place
// cost no more than one.
{
  const stacks = [];
  globalThis.dispatchEvent = ({info}) => { stacks.push(info.stack); };
  callFunctionWithAsyncStack(newFunction(`function listener() { for (let i = 0; i < 200; i++) { sink(); } }`), registered, "timer");
  assertEq(stacks.length, 200);
  assertEq(new Set(stacks.slice(50).map(({parent}) => parent)).size, 1, "one frame for all reports");
}

// A report that runs out of memory is dropped, and nothing else happens.
if (typeof oomTest === "function") {
  globalThis.dispatchEvent = () => {};
  oomTest(() => {
    const listener = newFunction("function listener() { for (let i = 0; i < 20; i++) {} sink(); }");
    callFunctionWithAsyncStack(listener, registered, "timer");
  });
}

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
