// A worker debugger script that takes the taint reports of its worker, as the
// recorder of foxtrot-cov does (external/foxhound/patch-coverage.py). It cannot
// listen in the worker, so it stops at the end of the function that the engine
// calls with each report.
"use strict";

const dbg = new Debugger();
const debuggee = dbg.addDebuggee(global);

dbg.onNewScript = script => {
  if (script.url !== "taint_reporting.js") {
    return;
  }
  dbg.onNewScript = undefined;
  const line = script.source.text.split("\n").findIndex(text => text.includes("return winfo"));
  const [offset] = script.getPossibleBreakpointOffsets({line: script.source.startLine + line});
  script.setBreakpoint(offset, {
    hit(frame) {
      const report = frame.environment.getVariable("winfo");
      const read = name => report.getOwnPropertyDescriptor(name).value;
      const str = read("str");
      const [{begin, end, flow}] = str.taint;
      postMessage(JSON.stringify([read("sink"), str.slice(begin, end), flow.at(-1).operation,
                                  read("loc").slice(0, 5)]));
    },
  });
};

debuggee.executeInGlobal("");
postMessage("ready");
