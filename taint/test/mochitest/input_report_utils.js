"use strict";

// Helpers of the input report mochitests. A test loads frame.html with a
// query, runs page code inside it, and reads the __inputreport events that
// reach the frame's window.

async function openInputFrame(query = "", hash = "") {
  let frame = document.createElement("iframe");
  let loaded = new Promise(resolve => {
    frame.onload = resolve;
  });
  frame.src = "frame.html" + query + hash;
  document.body.appendChild(frame);
  await loaded;
  let state = listenForInputReports(frame.contentWindow);
  state.frame = frame;
  return state;
}

// Collects the trusted __inputreport events that reach |win|.
function listenForInputReports(win) {
  let state = {win, events: [], untrusted: 0};
  let listener = e => {
    if (!e.isTrusted) {
      state.untrusted++;
      return;
    }
    state.events.push(e.detail);
  };
  win.addEventListener("__inputreport", listener, true);
  state.stop = () => win.removeEventListener("__inputreport", listener, true);
  return state;
}

function closeInputFrame(state) {
  state.frame.remove();
}

// Runs |code| as an inline script of the frame's document, so that its reads
// are made by page script of the frame.
function runInFrame(state, code) {
  let doc = state.win.document;
  let script = doc.createElement("script");
  script.textContent = code;
  doc.body.appendChild(script);
  script.remove();
}

// Waits until the microtask flush and any worker relay have delivered.
async function settle(ms = 0) {
  await new Promise(resolve => setTimeout(resolve, ms));
  await new Promise(resolve => setTimeout(resolve, 0));
}

function recordsOf(state) {
  return state.events.flatMap(detail => detail.records);
}

function findRecords(state, filter) {
  return recordsOf(state).filter(r =>
    Object.entries(filter).every(([k, v]) => r[k] === v)
  );
}

function setInputPrefs(extra = []) {
  return SpecialPowers.pushPrefEnv({
    set: [["tainting.input_report.enabled", true], ...extra],
  });
}

// Code that reads through |reader| from a one-caller wrapper often enough
// for Ion to run it.
function warmReads(reader, calls = 20000) {
  return `
    ${reader}
    function fxWrap() { return fxRead(); }
    for (let i = 0; i < ${calls}; i++) {
      fxWrap();
    }
  `;
}

// Checks that the records of one site, made with tainting.input_report.tier_in_key,
// came from Ion and an interpreter with the same site and presence.
function checkEveryTier(records, what) {
  let byTier = new Map();
  for (let r of records) {
    byTier.set(r.tier, `${r.site.line}:${r.site.pos}:${r.present}`);
  }
  info(`${what}: ${JSON.stringify([...byTier])}`);
  ok(byTier.has("ion"), `${what}: Ion reported`);
  ok(byTier.has("interp") || byTier.has("blinterp"), `${what}: an interpreter reported`);
  is(new Set(byTier.values()).size, 1, `${what}: one site and presence in every tier`);
  is(records.length, byTier.size, `${what}: one record per tier`);
}
