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

// The lookups of names that others than the page can supply have lists of their
// own: "undefined_property_lookups" and "dom_clobbering_properties".
function lookupsOf(state, list, filter = {}) {
  return state.events.flatMap(detail => detail[list] ?? []).filter(r =>
    Object.entries(filter).every(([k, v]) => r[k] === v)
  );
}

function findRecords(state, filter) {
  return recordsOf(state).filter(r =>
    Object.entries(filter).every(([k, v]) => r[k] === v)
  );
}

// Waits until so many records have come, since a worker may take long to start,
// and then a while for records that must not come.
async function untilRecords(state, filter, count = 1) {
  await SimpleTest.promiseWaitForCondition(
    () => findRecords(state, filter).length >= count,
    `${count} of the records ${JSON.stringify(filter)}`, 50, 1200);
  await settle(100);
}

// The places that called the code of a record, the nearest first. Events tell
// each stack and each place once, by a number.
function callersOf(state, stack) {
  const stacks = new Map(state.events.flatMap(detail => detail.stacks ?? []));
  return stacks.get(stack)?.map(place => placeOf(state, place));
}

function placeOf(state, number) {
  return new Map(state.events.flatMap(detail => detail.places ?? []))
      .get(number);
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

// Loads a frame that cannot be listened to from here, a data: frame or a
// sandboxed one. The frame runs |code|, collects its own trusted records and
// posts them back.
async function ownRecordsOf(attributes, code) {
  let frame = document.createElement("iframe");
  for (let [k, v] of Object.entries(attributes)) {
    frame.setAttribute(k, v);
  }
  let posted = new Promise(resolve => {
    window.addEventListener("message", function onMessage(e) {
      if (e.source === frame.contentWindow) {
        window.removeEventListener("message", onMessage);
        resolve(e.data);
      }
    });
  });
  let html = `<script>
    const records = [];
    addEventListener("__inputreport", e => {
      if (e.isTrusted) {
        records.push(...e.detail.records.map(r =>
          ({source: r.source, present: r.present, seq: r.seq,
            doc: e.detail.doc, subframe: e.detail.subframe})));
      }
    }, true);
    let threw = false;
    try { ${code} } catch (e) { threw = true; }
    setTimeout(() => parent.postMessage({threw, records}, "*"), 100);
  <\/script>`;
  if ("src" in attributes) {
    frame.src = attributes.src + encodeURIComponent(html);
  } else {
    frame.srcdoc = html;
  }
  document.body.appendChild(frame);
  let result = await posted;
  frame.remove();
  return result;
}

// The names of the operations in the taint flows of a string, sources
// included.
function taintOperationsOf(str) {
  let names = new Set();
  for (let range of str?.taint || []) {
    for (let op of range.flow) {
      names.add(op.operation);
    }
  }
  return names;
}
