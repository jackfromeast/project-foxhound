/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
"use strict";

const EventEmitter = require("resource://devtools/shared/event-emitter.js");

const INPUT_REPORT_PREF = "tainting.input_report.enabled";
const RECORD_NOTIFY_PREF = "tainting.record_notify.enabled";
const RECORD_GENERATION_PREF = "tainting.record_notify.generation";
const EXPORT_PATH_PREF = "devtools.foxhound.export.path";
const VIEW_PREF = "devtools.foxhound.selectedView";

let recordingPanels = 0;
let inputReportPrefBefore = false;

/**
 * The Foxhound panel shows the records Foxhound makes for the debugged page.
 */
class FoxhoundPanel extends EventEmitter {
  constructor(iframeWindow, toolbox, commands) {
    super();
    this.panelWin = iframeWindow;
    this._toolbox = toolbox;
    this._commands = commands;
    this._recording = false;
    this._exportPath = Services.prefs.getStringPref(EXPORT_PATH_PREF, "");
    this._exportQueue = Promise.resolve();
    this._onResourceAvailable = this._onResourceAvailable.bind(this);
  }

  async open() {
    this._view = this.panelWin.FoxhoundView;
    this._view.connect({
      setRecording: recording => this.setRecording(recording),
      forgetSeenSites: () => this._forgetSeenSites(),
      exportsReport: Boolean(this._exportPath),
      reportMerged: report => this._export([{ kind: "coverage_report", report }]),
      viewChanged: view => Services.prefs.setStringPref(VIEW_PREF, view),
      openInDebugger: (url, line, column) =>
        this._toolbox.viewSourceInDebugger(url, line, column),
    });

    const { TYPES } = this._commands.resourceCommand;
    await this._commands.resourceCommand.watchResources(
      [TYPES.FOXHOUND_COLLECTOR, TYPES.DOCUMENT_EVENT],
      { onAvailable: this._onResourceAvailable }
    );
    this.setRecording(true);
    this._view.setPageUrl(this._toolbox.target.url);
    this._view.showView(Services.prefs.getStringPref(VIEW_PREF, "records"));
    return this;
  }

  // Input reports and the browser's record announcements exist only while
  // their prefs are on. The prefs belong to the browser, not to a toolbox,
  // so they follow the number of panels that record.
  setRecording(recording) {
    if (recording === this._recording) {
      return;
    }
    this._recording = recording;
    if (recording) {
      if (recordingPanels++ === 0) {
        inputReportPrefBefore = Services.prefs.getBoolPref(
          INPUT_REPORT_PREF,
          false
        );
        Services.prefs.setBoolPref(INPUT_REPORT_PREF, true);
        Services.prefs.setBoolPref(RECORD_NOTIFY_PREF, true);
      }
    } else if (--recordingPanels === 0) {
      Services.prefs.setBoolPref(INPUT_REPORT_PREF, inputReportPrefBefore);
      Services.prefs.setBoolPref(RECORD_NOTIFY_PREF, false);
    }
    this._view.setRecording(recording);
  }

  // A sink site or event listener is reported once. After a navigation or a
  // clear they are new to the view, so the browser is told to report all again.
  _forgetSeenSites() {
    Services.prefs.setIntPref(
      RECORD_GENERATION_PREF,
      Services.prefs.getIntPref(RECORD_GENERATION_PREF, 0) + 1
    );
  }

  _onResourceAvailable(resources) {
    const { TYPES } = this._commands.resourceCommand;
    let outputs = [];
    // Each call renders the view, so it takes all outputs at once.
    const show = () => {
      if (outputs.length) {
        this._export(this._view.addCollectorOutputs(outputs));
        outputs = [];
      }
    };
    for (const resource of resources) {
      if (resource.resourceType === TYPES.FOXHOUND_COLLECTOR) {
        if (this._recording) {
          outputs.push(...resource.outputs);
        }
      } else if (
        resource.name === "will-navigate" &&
        resource.targetFront.isTopLevel
      ) {
        show();
        this._forgetSeenSites();
        this._view.onNavigate(resource.time, resource.newURI);
      }
    }
    show();
  }

  // While the export pref names a file, every record is appended to it as one
  // JSON line.
  _export(records) {
    if (!this._exportPath || !records.length) {
      return;
    }
    const text = records.map(record => JSON.stringify(record) + "\n").join("");
    this._exportQueue = this._exportQueue
      .then(() =>
        IOUtils.writeUTF8(this._exportPath, text, { mode: "appendOrCreate" })
      )
      .catch(console.error);
  }

  destroy() {
    if (this._destroyed) {
      return;
    }
    this._destroyed = true;
    const { TYPES } = this._commands.resourceCommand;
    this._commands.resourceCommand.unwatchResources(
      [TYPES.FOXHOUND_COLLECTOR, TYPES.DOCUMENT_EVENT],
      { onAvailable: this._onResourceAvailable }
    );
    this.setRecording(false);
    this.emit("destroyed");
  }
}

exports.FoxhoundPanel = FoxhoundPanel;
