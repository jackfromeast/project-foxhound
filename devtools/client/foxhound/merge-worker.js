/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
"use strict";

/* global importScripts, FoxhoundMerge */

// Merges the collector's records away from the browser's main thread, since
// one merge of a large page takes up to seconds. src/coverage-merger.js
// sends the messages.

importScripts("chrome://devtools/content/foxhound/foxhound-merge.js");

const SOURCES_DIR = "sources";

let records = [];

function clear() {
  records = [];
  FoxhoundMerge.clearMemoryFiles();
}

function add(added, blobs) {
  for (const { hash, ext, text } of blobs) {
    FoxhoundMerge.writeMemoryFile(`${SOURCES_DIR}/${hash}.${ext}`, text);
  }
  for (const record of added) {
    records.push(record);
  }
}

function merge(generation) {
  const start = performance.now();
  let report = null;
  try {
    const merged = FoxhoundMerge.mergeCoverageRecords(records, {
      sourcesDir: SOURCES_DIR,
    });
    report = merged.engines.spidermonkey || null;
  } catch (e) {
    console.error("Foxhound: the coverage merge failed", e);
  }
  postMessage({ generation, report, duration: performance.now() - start });
}

self.onmessage = ({ data }) => {
  switch (data.type) {
    case "clear":
      clear();
      break;
    case "add":
      add(data.records, data.blobs);
      break;
    case "merge":
      merge(data.generation);
      break;
  }
};
