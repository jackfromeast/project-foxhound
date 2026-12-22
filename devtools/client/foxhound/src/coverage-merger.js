/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
"use strict";

const WORKER_URL = "chrome://devtools/content/foxhound/merge-worker.js";
const MERGE_DELAY_MS = 300;
// A merge starts from all records, so its cost grows with the page. Waiting
// a multiple of the last one's duration bounds the share of a core it takes.
const MERGE_DELAY_FACTOR = 5;

/**
 * Keeps the coverage report of the collector's records, which a worker holds
 * and merges. A report is made only while `setNeeded(true)` holds, and
 * `onReport` gets it. An export reads every report, so with `everyUpdate`
 * the wait between merges does not grow.
 */
class CoverageMerger {
  constructor(onReport) {
    this._onReport = onReport;
    this._worker = new ChromeWorker(WORKER_URL);
    this._worker.onmessage = ({ data }) => this._onMerged(data);
    this._worker.onerror = event => {
      console.error("Foxhound: the coverage worker failed", event.message);
      this._merging = false;
    };
    this.everyUpdate = false;
    this._needed = false;
    this._stale = false;
    this._merging = false;
    this._timer = null;
    this._delay = MERGE_DELAY_MS;
    // Counts the clears, to drop the report of records cleared meanwhile.
    this._generation = 0;
  }

  /**
   * Whether records are waiting for a report.
   */
  get pending() {
    return this._stale || this._merging;
  }

  setNeeded(needed) {
    if (needed && !this._needed) {
      this._resetDelay();
    }
    this._needed = needed;
    this._schedule();
  }

  add(records, blobs) {
    if (!records.length && !blobs.length) {
      return;
    }
    this._worker.postMessage({ type: "add", records, blobs });
    this._stale = true;
    this._schedule();
  }

  clear() {
    this._worker.postMessage({ type: "clear" });
    this._generation++;
    this._stale = false;
    this._resetDelay();
  }

  destroy() {
    window.clearTimeout(this._timer);
    this._worker.terminate();
  }

  _resetDelay() {
    window.clearTimeout(this._timer);
    this._timer = null;
    this._delay = MERGE_DELAY_MS;
  }

  _schedule() {
    if (!this._needed || !this._stale || this._merging || this._timer) {
      return;
    }
    this._timer = window.setTimeout(() => this._merge(), this._delay);
  }

  _merge() {
    this._timer = null;
    if (!this._needed || !this._stale) {
      return;
    }
    this._stale = false;
    this._merging = true;
    this._worker.postMessage({ type: "merge", generation: this._generation });
  }

  _onMerged({ generation, report, duration }) {
    this._merging = false;
    if (generation === this._generation) {
      this._delay = this.everyUpdate
        ? MERGE_DELAY_MS
        : Math.max(MERGE_DELAY_MS, duration * MERGE_DELAY_FACTOR);
      // A failed merge has no report, so the last one stays.
      if (report) {
        this._onReport(report);
      }
    }
    this._schedule();
  }
}

module.exports = { CoverageMerger };
