/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

"use strict";

const Targets = require("resource://devtools/server/actors/targets/index.js");

const { setTimeout, clearTimeout } = ChromeUtils.importESModule(
  "resource://gre/modules/Timer.sys.mjs",
  { global: "contextual" }
);

const COLLECTOR_URL =
  "resource://devtools/shared/foxhound/FoxhoundCollector.js";
const FLUSH_INTERVAL_MS = 2000;
const BATCH_DELAY_MS = 100;

let sessionCount = 0;
let FoxhoundCollector = null;

// The collector is plain script that other hosts, such as Juggler's Runtime,
// can load too. It names Components, which a DevTools module does not have, so
// its scope provides it.
function loadCollector() {
  if (!FoxhoundCollector) {
    const scope = { Components: { classes: Cc, interfaces: Ci, utils: Cu } };
    Services.scriptloader.loadSubScript(COLLECTOR_URL, scope);
    FoxhoundCollector = scope.FoxhoundCollector;
  }
  return FoxhoundCollector;
}

/**
 * Hosts a Foxhound collector for the windows of a target and forwards the
 * record lines and source texts it would write to its coverage directory.
 * Counting starts when the watcher starts, so a page is reloaded to see the
 * coverage of its load. The globals that exist at the start hand their
 * scripts to the collector, so functions they run later count.
 */
class FoxhoundCollectorWatcher {
  async watch(targetActor, { onAvailable }) {
    if (
      targetActor.targetType !== Targets.TYPES.FRAME ||
      targetActor.typeName === "parentProcessTarget"
    ) {
      return;
    }
    const Collector = loadCollector();
    // What the collector asks of its host.
    this._debugger = targetActor.makeDebugger();
    this._executionContexts = new Map();

    this._nextContextId = 0;
    this._onAvailable = onAvailable;
    this._pending = [];
    this._timer = null;
    this._collector = new Collector(this, false, {
      id: `devtools:${++sessionCount}`,
      flushIntervalMs: FLUSH_INTERVAL_MS,
      fullRecords: true,
      sliced: true,
      workerRecords: targetActor.isTopLevelTarget,
      sink: {
        appendLines: (file, lines) => {
          this._queue({ file, lines });
          return true;
        },
        writeBlob: (hash, ext, text) => {
          this._queue({ blob: { hash, ext, text } });
        },
      },
    });
    this._debugger.addDebuggees();
    for (const global of this._debugger.getDebuggees()) {
      if (this._addContext(global)) {
        this._collector.adoptLoadedScripts(global);
      }
    }
    this._debugger.onNewDebuggee = global => this._addContext(global);
  }

  // A window that a navigation replaced has had its pagehide flush. Its
  // context is let go when the next one arrives.
  _releaseReplacedContexts() {
    for (const [id, context] of this._executionContexts) {
      const windowGlobal = Cu.isDeadWrapper(context._domWindow)
        ? null
        : context._domWindow.windowGlobalChild;
      if (windowGlobal?.isCurrentGlobal) {
        continue;
      }
      this._collector.flushContext(context);
      this._debugger.removeDebuggee(context._debuggee);
      this._executionContexts.delete(id);
      this._collector.releaseContext(context);
    }
  }

  // Only a global that became a context hands over its earlier scripts.
  _addContext(global) {
    const domWindow = global.unsafeDereference();
    if (!domWindow?.windowGlobalChild) {
      return false;
    }
    for (const context of this._executionContexts.values()) {
      if (context._debuggee === global) {
        return false;
      }
    }
    // The new context is registered first: releasing a replaced one prunes
    // every debuggee no context owns.
    this._executionContexts.set(++this._nextContextId, {
      _debuggee: global,
      _domWindow: domWindow,
    });
    this._collector.attachWindow(domWindow);
    this._releaseReplacedContexts();
    return true;
  }

  // A page can make many records in one task. They travel together.
  _queue(output) {
    this._pending.push(output);
    if (!this._timer) {
      this._timer = setTimeout(() => this._flush(), BATCH_DELAY_MS);
    }
  }

  _flush() {
    if (this._timer) {
      clearTimeout(this._timer);
      this._timer = null;
    }
    if (this._pending.length) {
      const outputs = this._pending;
      this._pending = [];
      this._onAvailable([{ outputs }]);
    }
  }

  destroy() {
    if (!this._collector) {
      return;
    }
    this._collector.dispose();
    this._flush();
    this._collector = null;
    this._debugger.onNewDebuggee = undefined;
    this._debugger.disable();
    this._debugger = null;
    this._executionContexts.clear();
  }
}

module.exports = FoxhoundCollectorWatcher;
