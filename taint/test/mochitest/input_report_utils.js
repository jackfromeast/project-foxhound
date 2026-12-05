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
  let state = {frame, win: frame.contentWindow, events: [], untrusted: 0};
  state.win.addEventListener(
    "__inputreport",
    e => {
      if (!e.isTrusted) {
        state.untrusted++;
        return;
      }
      state.events.push(e.detail);
    },
    true
  );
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
