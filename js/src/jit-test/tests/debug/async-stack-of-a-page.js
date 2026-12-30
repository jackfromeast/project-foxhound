// |jit-test| --async-stacks-capture-debuggee-only; exitstatus: 7
// With a debugger the engine keeps who called an asynchronous function. A page
// would see by that part of a stack that it is watched, so its own strings are
// those that it gets without a debugger. The saved frames and privileged code have
// all of it.

const CODE = `
  async function inner(how) {
    await 1;
    return how();
  }
  function outer(how) { return inner(how); }

  const HOW = {
    error: () => new Error().stack,
    thrown: () => { try { null.x; } catch (error) { return error.stack; } },
    nested: () => [1].map(function each() { return new Error().stack; })[0],
    target: () => {
      const target = {};
      Error.captureStackTrace?.(target);
      return target.stack;
    },
    exception: () => wasmIsSupported() ?
      new WebAssembly.Exception(new WebAssembly.Tag({parameters: []}), [], {traceStack: true}).stack : "",
  };
  async function stringsOf() {
    const strings = {};
    for (const [name, how] of Object.entries(HOW)) {
      strings[name] = await outer(how);
    }
    return JSON.stringify(strings);
  }
  const errorOf = () => outer(() => new Error());
  const savedOf = () => outer(() => saveStack());
`;

function namesOf(saved) {
  const names = [];
  for (let frame = saved; frame; frame = frame.parent ?? frame.asyncParent) {
    names.push(frame.functionDisplayName);
  }
  return names;
}

const page = newGlobal({newCompartment: true});
const privileged = newGlobal({newCompartment: true, systemPrincipal: true});
privileged.evaluate(`
  const {get} = Object.getOwnPropertyDescriptor(Error.prototype, "stack");
  const stackOf = error => get.call(error);
`);
page.evaluate(CODE);

// The jobs run when this script has ended, as those of a page do, so that no
// function of it stands in the stacks. |quit| tells that they came to the end.
(async function () {
  const alone = await page.eval("stringsOf()");
  assertEq(alone.includes("inner@"), true, alone);
  assertEq(alone.includes("outer@"), false, alone);
  assertEq(namesOf(await page.eval("savedOf()")).includes("outer"), false);

  const dbg = new Debugger(page);
  assertEq(await page.eval("stringsOf()"), alone);
  assertEq(namesOf(await page.eval("savedOf()")).includes("outer"), true);

  const error = await page.eval("errorOf()");
  assertEq(error.stack.includes("outer@"), false, error.stack);
  assertEq(privileged.eval("stackOf")(error).includes("async*outer@"), true);
  assertEq(error.stack.includes("outer@"), false, "also when privileged code has read it");

  // The page is not told either when a privileged script calls a function of the
  // engine for it, as it calls a listener.
  page.error = error;
  const listener = page.eval(`{
    const {get} = Object.getOwnPropertyDescriptor(Error.prototype, "stack");
    globalThis.out = {};
    Object.assign.bind(Object, out, Object.defineProperty({}, "seen", {enumerable: true, get: get.bind(error)}));
  }`);
  privileged.eval("listener => listener()")(listener);
  assertEq(page.out.seen, error.stack);

  // A debugger that asks for them for the page itself gets them there too.
  dbg.enableAsyncStack(page);
  assertEq(error.stack.includes("async*outer@"), true, error.stack);
  dbg.disableAsyncStack(page);

  dbg.removeDebuggee(page);
  assertEq(await page.eval("stringsOf()"), alone);
  quit(7);
})();
