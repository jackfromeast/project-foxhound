/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

"use strict";

/**
 * @fileoverview The Foxhound coverage collector: execution coverage, inputs,
 * routes, sanitizer calls and gates of the scripts a Debugger observes.
 *
 * The file is loaded with loadSubScript on the main thread and in workers, so
 * it uses no Components or ChromeUtils at the top level and declares its one
 * global with var, which a second load may repeat.
 *
 * A host owns a collector. It provides `_debugger`, the Debugger whose
 * debuggees are observed, and `_executionContexts`, a Map whose values have
 * `_debuggee` (the Debugger.Object of a global) and `_domWindow`. It calls
 * `attachWindow` for the window of each new context, `flushContext` and then
 * `releaseContext` around the removal of a context, and `dispose` at its end.
 *
 * Records are JSON lines. Without options they go to files under
 * FOXHOUND_COVERAGE_DIR, and the collector is off when that is unset. A host
 * that passes `options.sink` gets them instead, whatever the environment:
 * `sink.appendLines(filename, lines)` takes the lines a file of that name
 * would get and returns false to have them offered again, and
 * `sink.writeBlob(hash, ext, text)` takes a source text. `options.id` names
 * the sink's session, and `options.flushIntervalMs` sets the timer flush.
 *
 * A host with a sink also gets, as lines of the files the browser itself
 * writes for a crawl, the sink and event listener records of its windows
 * (`sm-sinks-`, `sm-handlers-`), which the browser announces to observers of
 * `foxhound-record` while the pref tainting.record_notify.enabled is set, and
 * those of workers when `options.workerRecords` is set.
 *
 * `options.fullRecords` adds every input report record and taint report
 * whole, as `input_report` and `taint_report` lines of `sm-reports-`. A crawl
 * leaves it off and keeps only what its coverage report counts.
 */
var FoxhoundCollector = class FoxhoundCollector {
  constructor(host, isWorker, options) {
    this._host = host;
    this._covSink = (options && options.sink) || null;
    this._covFullRecords = Boolean(options && options.fullRecords);
    // Taint reports alone, without every input report record: what a crawl
    // needs to name the flows of the sinks it counts.
    this._covTaintReports = this._covFullRecords || Boolean(options && options.taintReports);
    this._covWorkerRecords = Boolean(options && options.workerRecords);
    // A host whose user works with the page asks for the timer flush in
    // slices, so it never holds the page up for long.
    this._covSliced = Boolean(options && options.sliced);
    this._covRun = null;
    this._covNextRunAt = 0;
    // Loaded documents whose text is saved.
    this._covSavedDocuments = new WeakSet();
    this._covReportSeen = new Set();
    this._onCovTaintReport = (ev) => this._handleTaintReport(ev);
    this._covRecordObserver = null;
    this._covDir = '';
    this._covActive = false;
    this._covIsWorker = Boolean(isWorker);
    this._covWorkerEmit = null;
    this._covWorkerEmitSources = null;
    this._covDisposed = false;
    this._covFilterVendors = false;
    this._covProtected = new Set();
    this._covVendorSuffixes = null;
    this._covWindows = new Set();
    this._covSent = new Map();
    this._covBpCache = new WeakMap();
    this._covSourceCache = new WeakMap();
    this._covStaticBlocksCache = new WeakMap();
    this._covStaticBranchesCache = new WeakMap();
    this._covSavedSources = globalThis.foxtrotCovSavedSources ||
        (globalThis.foxtrotCovSavedSources = new WeakSet());
    this._covSavedHashes = globalThis.foxtrotCovSavedHashes ||
        (globalThis.foxtrotCovSavedHashes = new Set());
    this._covSavedRefs = globalThis.foxtrotCovSavedRefs ||
        (globalThis.foxtrotCovSavedRefs = new Set());
    this._covPageBySource = new WeakMap();
    this._covSavedHtmlKeys = globalThis.foxtrotCovSavedHtmlKeys ||
        (globalThis.foxtrotCovSavedHtmlKeys = new Set());
    this._covInputSeen = globalThis.foxtrotCovInputSeen ||
        (globalThis.foxtrotCovInputSeen = new Set());
    this._covTimer = null;
    this._onCovPageHide = (e) => {
      const win = e && e.currentTarget;
      const globals = [];
      for (const ctx of this._executionContexts.values()) {
        if (win && ctx._domWindow === win && ctx._debuggee) globals.push(ctx._debuggee);
      }
      this._dumpCoverage('pagehide', globals.length ? globals : undefined, [win]);
    };
    this._onCovInputReport = (ev) => this._handleInputReport(ev);
    if (isWorker && globalThis.__FOXTROT_COV_WORKER) {
      this._covActive = true;
      this._covVendorSuffixes = new Set(["6sc.co", "accounts.google.com", "adobedtm.com", "adroll.com", "ads-twitter.com", "adsrvr.org", "ajax.googleapis.com", "amazon-adsystem.com", "amplitude.com", "appdynamics.com", "bat.bing.com", "bugsnag.com", "cdn-cookieyes.com", "cdn.jsdelivr.net", "cdnjs.cloudflare.com", "challenges.cloudflare.com", "clarity.ms", "cloudflareinsights.com", "code.jquery.com", "cookiebot.com", "cookielaw.org", "cookieyes.com", "criteo.com", "criteo.net", "cse.google.com", "datadoghq-browser-agent.com", "datadoghq.com", "datadome.co", "doubleclick.net", "dynatrace.com", "facebook.net", "fbcdn.net", "fullstory.com", "google-analytics.com", "googleadservices.com", "googlesyndication.com", "googletagmanager.com", "gstatic.com", "hcaptcha.com", "heap-api.com", "heapanalytics.com", "hm.baidu.com", "hotjar.com", "hotjar.io", "hs-analytics.net", "hs-banner.com", "hsadspixel.net", "hscollectedforms.net", "hsforms.net", "intercom.io", "intercomassets.com", "intercomcdn.com", "js.stripe.com", "licdn.com", "maps.googleapis.com", "mixpanel.com", "mxpnl.com", "newrelic.com", "nr-data.net", "onetrust.com", "optimizely.com", "outbrain.com", "parsely.com", "qualified.com", "qualtrics.com", "quantserve.com", "quora.com", "recaptcha.net", "segment.com", "segment.io", "sentry-cdn.com", "sentry.io", "stripe.network", "stripecdn.com", "taboola.com", "tealiumiq.com", "tiktok.com", "tiqcdn.com", "unpkg.com", "usercentrics.eu", "youtube.com"]);
      this._debugger.collectCoverageInfo = true;
          this._installCovNewScriptHook();
    } else if (!isWorker && typeof Services !== 'undefined' && typeof Components !== 'undefined') {
      try {
        // A sink's session id stands where the directory does, as the key
        // of what this process already sent.
        const covDir = this._covSink ? String(options.id || 'sink') :
            Services.env.get('FOXHOUND_COVERAGE_DIR');
        if (covDir) {
          this._covDir = covDir;
          this._covActive = true;
          if (this._covSink) {
            this._covRecordObserver = {
              observe: (subject, topic, data) => this._handleNativeRecords(data),
            };
            Services.obs.addObserver(this._covRecordObserver, 'foxhound-record');
            this._covSavedSources = new WeakSet();
            this._covSavedHashes = new Set();
            this._covSavedRefs = new Set();
            this._covSavedHtmlKeys = new Set();
            this._covInputSeen = new Set();
          }
          const covStore = globalThis.foxtrotCovSentByDir ||
              (globalThis.foxtrotCovSentByDir = new Map());
          let sharedSent = covStore.get(covDir);
          if (!sharedSent) {
            sharedSent = new Map();
            covStore.set(covDir, sharedSent);
          }
          this._covSent = sharedSent;
          const fv = (Services.env.get('FOXHOUND_COVERAGE_FILTER_VENDORS') || '').toLowerCase();
          this._covFilterVendors = fv === '1' || fv === 'true';
          if (Services.env.get('FOXHOUND_COVERAGE_TAINT_REPORTS') === '1') this._covTaintReports = true;
          const prot = Services.env.get('FOXHOUND_COVERAGE_PROTECTED_DOMAINS') || '';
          for (const item of prot.split(',')) {
            const norm = item.trim().toLowerCase().replace(/^https?:\/\//, '')
                .replace(/\/.*$/, '').replace(/:\d+$/, '');
            if (norm) this._covProtected.add(norm);
          }
          this._covVendorSuffixes = new Set(["6sc.co", "accounts.google.com", "adobedtm.com", "adroll.com", "ads-twitter.com", "adsrvr.org", "ajax.googleapis.com", "amazon-adsystem.com", "amplitude.com", "appdynamics.com", "bat.bing.com", "bugsnag.com", "cdn-cookieyes.com", "cdn.jsdelivr.net", "cdnjs.cloudflare.com", "challenges.cloudflare.com", "clarity.ms", "cloudflareinsights.com", "code.jquery.com", "cookiebot.com", "cookielaw.org", "cookieyes.com", "criteo.com", "criteo.net", "cse.google.com", "datadoghq-browser-agent.com", "datadoghq.com", "datadome.co", "doubleclick.net", "dynatrace.com", "facebook.net", "fbcdn.net", "fullstory.com", "google-analytics.com", "googleadservices.com", "googlesyndication.com", "googletagmanager.com", "gstatic.com", "hcaptcha.com", "heap-api.com", "heapanalytics.com", "hm.baidu.com", "hotjar.com", "hotjar.io", "hs-analytics.net", "hs-banner.com", "hsadspixel.net", "hscollectedforms.net", "hsforms.net", "intercom.io", "intercomassets.com", "intercomcdn.com", "js.stripe.com", "licdn.com", "maps.googleapis.com", "mixpanel.com", "mxpnl.com", "newrelic.com", "nr-data.net", "onetrust.com", "optimizely.com", "outbrain.com", "parsely.com", "qualified.com", "qualtrics.com", "quantserve.com", "quora.com", "recaptcha.net", "segment.com", "segment.io", "sentry-cdn.com", "sentry.io", "stripe.network", "stripecdn.com", "taboola.com", "tealiumiq.com", "tiktok.com", "tiqcdn.com", "unpkg.com", "usercentrics.eu", "youtube.com"]);
          this._debugger.collectCoverageInfo = true;
          // Checks every held-tree walk against findScripts and counts
          // recordable scripts the walk missed (a measurement mode).
          this._covVerifyWalk = Services.env.get('FOXTROT_COV_VERIFY_WALK') === '1';
          this._installCovNewScriptHook();
          try {
            const timer = Components.classes['@mozilla.org/timer;1']
                .createInstance(Components.interfaces.nsITimer);
            const cb = {
              QueryInterface: ChromeUtils.generateQI([Components.interfaces.nsITimerCallback]),
              notify: () => {
                if (this._covSliced) this._startSlicedRun();
                else this._dumpCoverage('timer');
              },
            };
            timer.initWithCallback(cb, (options && options.flushIntervalMs) || 15000,
                Components.interfaces.nsITimer.TYPE_REPEATING_SLACK);
            this._covTimer = timer;
          } catch {}
        }
      } catch {}
    }
  }

  /**
   * Starts following a window of a new execution context.
   */
  attachWindow(domWindow) {
    if (!this._covActive || this._covDisposed) return;
    this._covWindows.add(domWindow);
    try {
      domWindow.addEventListener('pagehide', this._onCovPageHide);
      // The system group gets input reports also while the pref
      // javascript.options.tainting_page_api keeps them from page script.
      domWindow.addEventListener('__inputreport', this._onCovInputReport,
          {capture: true, mozSystemGroup: true}, false);
      if (this._covTaintReports) {
        // A taint report is an event page script dispatches, so the listener
        // takes untrusted events.
        domWindow.addEventListener('__taintreport', this._onCovTaintReport, true, true);
      }
    } catch {}
  }

  /**
   * Takes in the scripts a global ran before it became a debuggee. A host
   * that attaches to a page already loaded calls this for the page's
   * globals; otherwise the flush would see only scripts compiled later.
   * Counting starts at the call, so what ran during the load stays
   * uncounted until the page loads again.
   */
  adoptLoadedScripts(debuggee) {
    if (!this._covActive || this._covDisposed || !this._covHeld) return;
    let scripts;
    try {
      scripts = this._debugger.findScripts({global: debuggee});
    } catch (e) {
      this._logCoverageError('adoptLoadedScripts', e);
      this._covHeldPartial.add(debuggee);
      return;
    }
    // Inner functions come with their parents, and the held-script cap
    // counts each held script, so only the outermost ones are held.
    const inner = new Set();
    for (const script of scripts) {
      if (script.format === 'wasm') continue;
      try {
        for (const child of script.getChildScripts()) inner.add(child);
      } catch {}
    }
    for (const script of scripts) {
      if (!inner.has(script)) this._covHoldScript(script);
    }
  }

  /**
   * Flushes an execution context that is going away. The host calls this
   * while the context's global is still a debuggee.
   */
  flushContext(context) {
    // Only the dying context can lose data here; the rest of the process
    // is flushed by its own pagehide, destroy, timer or dispose.
    if (this._covActive && !this._covDisposed) {
      this._dumpCoverage('destroy', [context._debuggee], []);
    }
  }

  /**
   * Lets go of an execution context the host has removed from its debugger
   * and from `_executionContexts`.
   */
  releaseContext(context) {
    this._releaseHeldScripts([context._debuggee]);
    if (this._covActive && !this._covDisposed && !this._covIsWorker) {
      this._pruneStaleDebuggees();
    }
    const domWindow = context._domWindow;
    if (!domWindow || !this._covWindows.has(domWindow)) return;
    for (const ctx of this._executionContexts.values()) {
      if (ctx._domWindow === domWindow) return;
    }
    try {
      domWindow.removeEventListener('pagehide', this._onCovPageHide);
      domWindow.removeEventListener('__inputreport', this._onCovInputReport,
          {capture: true, mozSystemGroup: true});
      domWindow.removeEventListener('__taintreport', this._onCovTaintReport, true);
    } catch {}
    this._covWindows.delete(domWindow);
  }

  /**
   * Flushes what is left and stops.
   */
  dispose() {
    if (this._covTimer) {
      try {
        this._covTimer.cancel();
      } catch {}
      this._covTimer = null;
    }
    if (this._covActive && !this._covDisposed) {
      this._dumpCoverage('dispose');
    }
    this._covDisposed = true;
    // A sink's session ends here, so what the process keeps under its id
    // would never be read again.
    if (this._covSink) {
      for (const name of ['foxtrotCovSentByDir', 'foxtrotCovHitStatesByDir',
        'foxtrotCovKnownByDir', 'foxtrotCovTotalsByDir']) {
        if (globalThis[name]) globalThis[name].delete(this._covDir);
      }
    }
    if (this._covRecordObserver) {
      try {
        Services.obs.removeObserver(this._covRecordObserver, 'foxhound-record');
      } catch {}
      this._covRecordObserver = null;
    }
    for (const win of this._covWindows) {
      try {
        win.removeEventListener('pagehide', this._onCovPageHide);
        win.removeEventListener('__inputreport', this._onCovInputReport,
            {capture: true, mozSystemGroup: true});
        win.removeEventListener('__taintreport', this._onCovTaintReport, true);
      } catch {}
    }
    this._covWindows.clear();
  }

  // The records the browser announces go to every collector of the process,
  // so each keeps those of its own windows. A sink record names its window,
  // a handler record the URL of its page, and a worker's sink record neither.
  _handleNativeRecords(data) {
    if (!this._covActive || this._covDisposed) return;
    try {
      const windowIds = new Set();
      const urls = new Set();
      for (const win of this._covWindows) {
        try {
          windowIds.add(String(win.windowGlobalChild.innerWindowId));
          urls.add(win.location.href);
        } catch {}
      }
      const pid = Services.appinfo ? Services.appinfo.processID : 0;
      const time = Date.now();
      const sinks = [];
      const handlers = [];
      for (const record of JSON.parse(data)) {
        record.time = time;
        if (record.kind === 'sink_reach') {
          const own = record.worker ? this._covWorkerRecords : windowIds.has(record.windowId);
          if (own) sinks.push(JSON.stringify(record));
        } else if (urls.has(record.pageUrl)) {
          handlers.push(JSON.stringify(record));
        }
      }
      if (sinks.length) this._appendCovFile('sm-sinks-' + pid + '.jsonl', sinks);
      if (handlers.length) this._appendCovFile('sm-handlers-' + pid + '.jsonl', handlers);
    } catch (e) {
      this._logCoverageError('native-records', e);
    }
  }

  // A report for an about:, data: or javascript: document is dispatched on
  // its own window and again on its parent, both with one doc and seq.
  _covIsRepeatedReport(kind, doc, seq) {
    if (doc === undefined || doc === null || seq === undefined || seq === null) return false;
    const key = kind + ':' + doc + ':' + seq;
    if (this._covReportSeen.has(key)) return true;
    if (this._covReportSeen.size >= 50000) this._covReportSeen.clear();
    this._covReportSeen.add(key);
    return false;
  }

  _covClip(value) {
    const text = String(value);
    return text.length > 400 ? text.slice(0, 400) : text;
  }

  // The call that delivers a taint report, and calls made by privileged
  // code that handles it, are steps of the flow but not of the page.
  _covIsPageStep(step) {
    if (step.operation !== 'function') return true;
    const filename = String((step.location && step.location.filename) || '');
    return !(step.arguments && step.arguments[0] === 'ReportTaintSink') &&
        !filename.startsWith('resource:') && !filename.startsWith('chrome:');
  }

  _covDescribeTaint(taint, str) {
    const ranges = [];
    if (!taint) return ranges;
    const whole = str === undefined ? '' : String(str);
    for (const range of Array.from(taint).slice(0, 16)) {
      const flow = Array.from(range.flow || []).filter((step) => this._covIsPageStep(step));
      ranges.push({
        begin: Number(range.begin),
        end: Number(range.end),
        // The tainted text itself, which a long value's clipped copy may miss.
        text: whole.slice(Number(range.begin), Math.min(Number(range.end), Number(range.begin) + 200)),
        stepsTotal: flow.length,
        steps: flow.slice(0, 64).map((step) => ({
          operation: String(step.operation),
          source: Boolean(step.source),
          repeats: Boolean(step.repeats),
          builtin: Boolean(step.builtin),
          arguments: Array.from(step.arguments || []).slice(0, 4).map((arg) => this._covClip(arg)),
          location: step.location ? {
            filename: String(step.location.filename || ''),
            line: Number(step.location.line) || 0,
            pos: Number(step.location.pos) || 0,
            function: String(step.location.function || ''),
          } : null,
        })),
      });
    }
    return ranges;
  }

  _handleTaintReport(ev) {
    if (!this._covActive || this._covDisposed || !this._covTaintReports) return;
    try {
      const detail = Components.utils.waiveXrays(ev.detail);
      // In a crawl the recorder of a worker tells of its flows, which the window
      // hears of too.
      if (!detail || (detail.worker && !this._covSink)) return;
      if (this._covIsRepeatedReport('taint', detail.doc, detail.seq)) return;
      // Read first: a call that takes the tainted string as an argument adds
      // a function step to its flow.
      const taint = detail.str.taint;
      const pid = Services.appinfo ? Services.appinfo.processID : 0;
      this._appendCovFile('sm-reports-' + pid + '.jsonl', [JSON.stringify({
        kind: 'taint_report',
        engine: 'spidermonkey',
        time: Date.now(),
        sink: String(detail.sink),
        frameUrl: String(detail.worker || detail.loc),
        worker: Boolean(detail.worker),
        value: this._covClip(detail.str),
        valueLength: String(detail.str).length,
        ranges: this._covDescribeTaint(taint, detail.str),
        doc: detail.doc === undefined ? null : String(detail.doc),
        seq: detail.seq === undefined ? null : Number(detail.seq),
      })]);
    } catch (e) {
      this._logCoverageError('taint-report', e);
    }
  }

  // Every record of an input report, whole.
  _covFullInputReports(records, docId, frameUrl, workers) {
    const time = Date.now();
    const out = [];
    for (let i = 0; i < records.length; i++) {
      const record = records[i];
      if (!record || this._covIsRepeatedReport('input', docId, record.seq)) continue;
      const worker = typeof record.worker === 'number' ? workers[record.worker] : null;
      out.push(JSON.stringify({
        kind: 'input_report',
        engine: 'spidermonkey',
        time,
        frameUrl,
        doc: docId,
        workerUrl: worker ? String(worker.worker_url || worker) : null,
        record,
      }));
    }
    if (out.length) {
      const pid = Services.appinfo ? Services.appinfo.processID : 0;
      this._appendCovFile('sm-reports-' + pid + '.jsonl', out);
    }
  }

  get _debugger() {
    return this._host._debugger;
  }

  get _executionContexts() {
    return this._host._executionContexts;
  }

  _setWorkerCoverageEmitter(emitFn, emitSourcesFn) {
    this._covWorkerEmit = emitFn;
    this._covWorkerEmitSources = emitSourcesFn || null;
    if (this._covActive) this._dumpCoverage();
  }

  _hashText(text) {
    // A host can load this file in a scope where each use of a global is
    // looked up by name. In this loop that took a second for 8 MB.
    const imul = Math.imul;
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b9;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      h1 ^= c;
      h1 = imul(h1, 0x01000193);
      h2 ^= (c + i) & 0xffff;
      h2 = imul(h2, 0x85ebca6b);
    }
    return (h1 >>> 0).toString(16).padStart(8, '0') +
        (h2 >>> 0).toString(16).padStart(8, '0') + '-' + text.length;
  }

  // Records hold only keys not sent before, and the sent sets already
  // count them, so lines that fail to reach their file are kept and
  // written ahead of the next lines for it, up to
  // 20000 lines per file.
  _appendCovFile(filename, lines) {
    if (!this._covUnwrittenByFile) this._covUnwrittenByFile = new Map();
    const queued = this._covUnwrittenByFile.get(filename);
    const all = queued ? queued.concat(lines) : lines;
    if (!all.length) return;
    // A failed write can stop mid-line; a leading newline keeps the
    // first retried line whole.
    if (this._appendJsonlFile(filename, queued ? [''].concat(all) : all)) {
      this._covUnwrittenByFile.delete(filename);
      return;
    }
    this._covWriteFailures = (this._covWriteFailures || 0) + 1;
    const over = all.length - 20000;
    if (over > 0) this._covUnwrittenDropped = (this._covUnwrittenDropped || 0) + over;
    this._covUnwrittenByFile.set(filename, over > 0 ? all.slice(over) : all);
  }

  // Returns whether every line reached the file.
  _appendJsonlFile(filename, lines) {
    if (!this._covDir || !lines || !lines.length) return true;
    if (this._covSink) {
      try {
        return this._covSink.appendLines(filename, lines.filter(Boolean)) !== false;
      } catch {
        return false;
      }
    }
    try {
      const file = Components.classes['@mozilla.org/file/local;1']
          .createInstance(Components.interfaces.nsIFile);
      file.initWithPath(this._covDir);
      file.append(filename);
      const stream = Components.classes['@mozilla.org/network/file-output-stream;1']
          .createInstance(Components.interfaces.nsIFileOutputStream);
      stream.init(file, 0x02 | 0x08 | 0x10, 0o644, 0);
      const raw = lines.join('\n') + '\n';
      const bytes = raw.replace(/[\u0080-\uffff]/g, (c) =>
          '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
      let written = 0;
      try {
        while (written < bytes.length) {
          const n = stream.write(written ? bytes.slice(written) : bytes, bytes.length - written);
          if (!(n > 0)) break;
          written += n;
        }
      } finally {
        stream.close();
      }
      return written === bytes.length;
    } catch {
      return false;
    }
  }

  _writeSourceBlob(hash, ext, text) {
    if (!this._covDir || !hash || typeof text !== 'string') return;
    const blobKey = hash + '.' + ext;
    if (this._covSavedHashes.has(blobKey)) return;
    this._covSavedHashes.add(blobKey);
    if (this._covSink) {
      try {
        if (this._covSink.writeBlob) this._covSink.writeBlob(hash, ext, text);
      } catch {}
      return;
    }
    try {
      const srcDir = Components.classes['@mozilla.org/file/local;1']
          .createInstance(Components.interfaces.nsIFile);
      srcDir.initWithPath(this._covDir);
      srcDir.append('sources');
      if (!srcDir.exists()) {
        try { srcDir.create(Components.interfaces.nsIFile.DIRECTORY_TYPE, 0o755); } catch {}
      }
      const blob = srcDir.clone();
      blob.append(blobKey);
      if (!blob.exists()) {
        const fos = Components.classes['@mozilla.org/network/file-output-stream;1']
            .createInstance(Components.interfaces.nsIFileOutputStream);
        fos.init(blob, 0x02 | 0x08 | 0x20, 0o644, 0);
        const cos = Components.classes['@mozilla.org/intl/converter-output-stream;1']
            .createInstance(Components.interfaces.nsIConverterOutputStream);
        cos.init(fos, 'UTF-8');
        cos.writeString(text);
        cos.close();
      }
    } catch {}
  }

  // The address of the document that a script is in, as it was when the script
  // was new, since an app may change it before the next flush. It has no query,
  // because one page is opened with many, but the route that an app keeps in
  // the fragment.
  _covPageOfScript(s) {
    const src = s.source;
    const known = this._covPageBySource.get(src);
    if (known !== undefined) return known;
    let page = '';
    try {
      const global = s.global;
      for (const ctx of this._executionContexts.values()) {
        if (ctx._debuggee !== global || !ctx._domWindow) continue;
        page = this._covPageAddress(ctx._domWindow.document.documentURIObject.spec);
        break;
      }
    } catch {}
    if (page) this._covPageBySource.set(src, page);
    return page;
  }

  _covPageAddress(url) {
    const page = this._pageUrlOf(url);
    const [, route = ''] = /^[^#]*(#!?\/[^?#]*)/.exec(page) || [];
    return page.split(/[?#]/, 1)[0] + route;
  }

  _maybeSaveScriptSource(s, url, sourceRefsOut, workerSourcesOut) {
    try {
      const src = s.source;
      if (!src || this._covSavedSources.has(src)) return;
      this._covSavedSources.add(src);
      const text = src.text;
      if (typeof text !== 'string' || !text.length || text.length > 4194304) return;
      const hash = this._covSourceHash(src);
      const startLine = src.startLine || 1;
      const startColumn = src.startColumn || 1;
      if (this._covIsWorker) {
        workerSourcesOut.push({url, hash, startLine, startColumn, text});
      } else {
        this._writeSourceBlob(hash, 'js', text);
        const pageUrl = this._covPageOfScript(s);
        const ref = JSON.stringify({
          kind: 'source_ref',
          engine: 'spidermonkey',
          url,
          hash,
          startLine,
          startColumn,
          worker: false,
          ...(pageUrl ? {pageUrl} : {}),
        });
        // Once for each page of a script, however often the page is opened.
        if (this._covSavedRefs.has(ref)) return;
        this._covSavedRefs.add(ref);
        sourceRefsOut.push(ref);
      }
    } catch {}
  }

  // A client router tests the page's path against each route pattern, so a
  // comparison whose tested string came from the path names a route. Only
  // those comparisons are kept, once per constant, site and outcome.
  _routeCompareEntry(r, workers, frameUrl, docId) {
    try {
      const sources = r.taint_sources && typeof r.taint_sources.length === 'number' ?
          Array.from(r.taint_sources, String) : [];
      if (!sources.some((src) => /(^|\.)pathname$/.test(src) || src === 'location.href' ||
          src === 'document.URL')) {
        return null;
      }
      const constant = typeof r.key === 'string' ? r.key : '';
      if (!constant || constant.length > 400) return null;
      const site = r.site || null;
      const siteUrl = site && typeof site.filename === 'string' ?
          this._stackFileUrl(site.filename) : '';
      const line = site ? (Number(site.line) || 0) : 0;
      const col = site ? (Number(site.pos) || 0) : 0;
      const op = typeof r.operation === 'string' ? r.operation : '';
      const matched = Boolean(r.present);
      const key = op + '|' + constant + '|' + siteUrl + '|' + line + '|' + col + '|' + (matched ? 1 : 0);
      if (!this._covRouteSeen) this._covRouteSeen = new Set();
      if (this._covRouteSeen.has(key) || this._covRouteSeen.size >= 50000) return null;
      this._covRouteSeen.add(key);
      return JSON.stringify({
        kind: 'route_compare',
        engine: 'spidermonkey',
        op,
        constant,
        flags: typeof r.flags === 'string' ? r.flags : '',
        matched,
        sources,
        siteUrl,
        line,
        col,
        frameUrl: this._pageUrlOf(frameUrl),
      });
    } catch {
      return null;
    }
  }

  // A comparison on the query or fragment names the key a page parses out of
  // the URL itself, such as a regex for [?&]lang=, where no property read does.
  // One on the data of a message tells what a listener wants of it.
  _inputCompareEntry(r, frameUrl) {
    try {
      const sources = r.taint_sources && typeof r.taint_sources.length === 'number' ?
          Array.from(r.taint_sources, String) : [];
      if (!sources.some((src) => src === 'location.search' || src === 'location.hash' ||
          src === 'location.href' || src === 'document.URL' || src === 'URL.search' ||
          src === 'URL.hash' || src === 'MessageEvent')) {
        return null;
      }
      const constant = typeof r.key === 'string' ? r.key : '';
      if (!constant || constant.length > 128 || !/[A-Za-z_]/.test(constant)) return null;
      const op = typeof r.operation === 'string' ? r.operation : '';
      const matched = Boolean(r.present);
      const site = r.site || null;
      const siteUrl = site && typeof site.filename === 'string' ? this._stackFileUrl(site.filename) : '';
      const line = site ? (Number(site.line) || 0) : 0;
      const col = site ? (Number(site.pos) || 0) : 0;
      // Not by the compared text, which may be another in every message.
      const key = [op, constant, frameUrl, siteUrl, line, col, matched].join('|');
      if (!this._covInputCompareSeen) this._covInputCompareSeen = new Set();
      if (this._covInputCompareSeen.has(key) || this._covInputCompareSeen.size >= 20000) return null;
      this._covInputCompareSeen.add(key);
      return JSON.stringify({
        kind: 'input_compare',
        engine: 'spidermonkey',
        op,
        constant,
        // Enough to tell a parameter's name from its value.
        value: typeof r.excerpt === 'string' ? r.excerpt.slice(0, 60) : '',
        matched,
        sources,
        siteUrl,
        line,
        col,
        frameUrl: this._pageUrlOf(frameUrl),
      });
    } catch {
      return null;
    }
  }

  // Next.js lists every page of the app in a plain global object; reading
  // its keys runs no page code.
  _maybeSaveRouteManifests(windows) {
    if (this._covIsWorker || !this._covDir || !this._covWindows) return;
    const out = [];
    for (const win of (windows || this._covWindows)) {
      try {
        const raw = (typeof Components !== 'undefined' && Components.utils &&
            typeof Components.utils.waiveXrays === 'function') ?
            Components.utils.waiveXrays(win) : win;
        const manifest = raw.__BUILD_MANIFEST;
        if (!manifest || typeof manifest !== 'object') continue;
        const docUrl = String(win.document && win.document.documentURI || '').split('#')[0];
        if (!/^https?:/.test(docUrl)) continue;
        const pages = [];
        for (const k of Object.keys(manifest)) {
          if (typeof k === 'string' && k.startsWith('/') && pages.length < 2000) pages.push(k);
        }
        if (!pages.length) continue;
        const key = docUrl.replace(/^(https?:\/\/[^/]+).*$/, '$1') + '|' + pages.length;
        if (!this._covManifestSeen) this._covManifestSeen = new Set();
        if (this._covManifestSeen.has(key)) continue;
        this._covManifestSeen.add(key);
        out.push(JSON.stringify({
          kind: 'route_manifest',
          engine: 'spidermonkey',
          source: 'next-build-manifest',
          pageUrl: docUrl,
          pages,
        }));
      } catch {}
    }
    if (out.length) {
      const pid = Services.appinfo ? Services.appinfo.processID : 0;
      this._appendCovFile('sm-routes-' + pid + '.jsonl', out);
    }
  }

  // The text of a large document takes a quarter second to make. So it is
  // saved once the document has loaded, and again as the document goes away,
  // when it is another one by then.
  _maybeSaveDocuments(windows, isEnd) {
    if (this._covIsWorker || !this._covDir || !this._covWindows) return;
    const refs = [];
    for (const win of (windows || this._covWindows)) {
      try {
        const doc = win.document;
        if (!doc || !doc.documentElement) continue;
        if (!isEnd && (doc.readyState !== 'complete' || this._covSavedDocuments.has(doc))) continue;
        const docUrl = String(doc.documentURI || (win.location ? win.location.href : '')).split('#')[0];
        if (!docUrl || (!docUrl.startsWith('http://') && !docUrl.startsWith('https://'))) continue;
        if (this._shouldSkipCoverageUrl(docUrl)) continue;
        this._covSavedDocuments.add(doc);
        const html = doc.documentElement.outerHTML;
        if (typeof html !== 'string' || !html.length || html.length > 2097152) continue;
        const hash = this._hashText(html);
        const htmlKey = docUrl + '|' + hash;
        if (this._covSavedHtmlKeys.has(htmlKey)) continue;
        this._covSavedHtmlKeys.add(htmlKey);
        this._writeSourceBlob(hash, 'html', html);
        refs.push(JSON.stringify({
          kind: 'html_ref',
          engine: 'spidermonkey',
          url: docUrl,
          hash,
        }));
      } catch {}
    }
    if (refs.length) {
      const pid = Services.appinfo ? Services.appinfo.processID : 0;
      this._appendCovFile('sm-sources-' + pid + '.jsonl', refs);
    }
  }

  _classifyInputSource(source) {
    if (!source) return null;
    if (source.startsWith('location.') || source.startsWith('WorkerLocation.') ||
        source === 'URLSearchParams' || source === 'URL' || source === 'Link' ||
        source === 'document.URL' || source === 'document.documentURI' ||
        source === 'document.baseURI' || source === 'document.referrer' ||
        source === 'server.reflection' ||
        source === 'history.state' || source === 'NavigationHistoryEntry' ||
        source === 'NavigationHistoryEntry.url' || source === 'NavigationDestination.url') {
      return 'url';
    }
    if (source === 'document.cookie' || source === 'cookieStore' ||
        source === 'localStorage' || source === 'sessionStorage' ||
        source === 'StorageEvent' || source === 'IndexedDB') {
      return 'cookieStorage';
    }
    if (source === 'window.name' || source === 'MessageEvent') {
      return 'crossContext';
    }
    return null;
  }

  _handleInputReport(ev) {
    if (!this._covActive || this._covDisposed || this._covIsWorker || !this._covDir) return;
    try {
      if (!ev || !ev.isTrusted || !ev.detail) return;
      const detail = (typeof Components !== 'undefined' && Components.utils &&
          typeof Components.utils.waiveXrays === 'function') ?
          Components.utils.waiveXrays(ev.detail) : ev.detail;
      const records = detail && detail.records;
      if (!records || typeof records.length !== 'number' || !records.length) return;
      const docId = String(detail.doc || '');
      const frameUrl = String(detail.frame_url || '');
      const workers = detail.workers && typeof detail.workers.length === 'number' ?
          detail.workers : [];
      if (this._covFullRecords) {
        try {
          this._covFullInputReports(records, docId, frameUrl, workers);
        } catch (e) {
          this._logCoverageError('input-report', e);
        }
      }
      const out = [];
      for (let i = 0; i < records.length; i++) {
        const r = records[i];
        if (!r) continue;
        const rKind = String(r.kind || '');
        if (rKind === 'compare') {
          const rc = this._routeCompareEntry(r, workers, frameUrl, docId);
          if (rc) out.push(rc);
          const ic = this._inputCompareEntry(r, frameUrl);
          if (ic) out.push(ic);
          continue;
        }
        if (rKind !== 'read' && rKind !== 'enumerate' && rKind !== 'property' &&
            rKind !== 'reflection') continue;
        const dedupKey = docId + ':' + String(r.seq);
        if (this._covInputSeen.has(dedupKey)) continue;
        this._covInputSeen.add(dedupKey);
        // A property record reads a page object whose value holds input data,
        // such as a router's parsed query, so its input is the value's taint.
        const objectSources = rKind === 'property' && r.taint_sources &&
            typeof r.taint_sources.length === 'number' ? r.taint_sources : null;
        const source = objectSources ? String(objectSources[0] || '') : String(r.source || '');
        const category = this._classifyInputSource(source);
        if (!category) continue;
        const wObj = (typeof r.worker === 'number' && workers[r.worker]) ?
            workers[r.worker] : null;
        const workerUrl = wObj && typeof wObj.worker_url === 'string' ?
            wObj.worker_url : (typeof wObj === 'string' ? wObj : '');
        const site = r.site || null;
        const rawSiteUrl = (site && typeof site.filename === 'string' && site.filename) ?
            site.filename : (workerUrl || frameUrl);
        const siteUrl = this._stackFileUrl(rawSiteUrl);
        if (!siteUrl || !/^(https?:\/\/|blob:https?:\/\/|data:)/.test(siteUrl)) continue;
        if (this._shouldSkipCoverageUrl(siteUrl)) continue;
        const entry = {
          kind: 'input_read',
          engine: 'spidermonkey',
          category,
          source,
          op: objectSources ? 'property' : (typeof r.operation === 'string' ? r.operation : ''),
          key: (typeof r.key === 'string' || typeof r.key === 'number') ? ('' + r.key) : null,
          present: Boolean(r.present),
          siteUrl,
          line: site ? (Number(site.line) || 0) : 0,
          col: site ? (Number(site.pos) || 0) : 0,
          fn: site && typeof site.function === 'string' ? site.function : '',
          worker: workerUrl ? workerUrl : (typeof r.worker === 'number'),
          frameUrl: this._pageUrlOf(frameUrl),
        };
        if (objectSources) {
          // Reads with one mark are of one object and its copies, and `via` tells
          // how input came into it, such as a name of the query as its key.
          entry.mark = Number(r.mark) || 0;
          if (typeof r.via === 'string') entry.via = r.via;
        }
        if (typeof r.channel === 'string' && r.channel) entry.channel = r.channel;
        if (r.names && typeof r.names.length === 'number' && r.names.length > 0) {
          const names = [];
          const lim = Math.min(r.names.length, 64);
          for (let j = 0; j < lim; j++) {
            const nv = r.names[j];
            if (typeof nv === 'string' || typeof nv === 'number') names.push('' + nv);
          }
          entry.names = names;
        }
        out.push(JSON.stringify(entry));
      }
      if (out.length) {
        const pid = Services.appinfo ? Services.appinfo.processID : 0;
        this._appendCovFile('sm-inputs-' + pid + '.jsonl', out);
      }
    } catch {}
  }

  _shouldSkipCoverageUrl(url) {
    if (url.startsWith('data:')) return false;
    const m = /^(?:blob:)?https?:\/\/([^\/:?#]+)/i.exec(url);
    if (!m) return true;
    if (!this._covFilterVendors) return false;
    const host = m[1].toLowerCase();
    const urlNoQuery = url.split(/[?#]/, 1)[0];
    if (/\/cdn-cgi\/challenge-platform\//i.test(urlNoQuery)) {
      return true;
    }
    if (this._covProtected && this._covProtected.size) {
      let p = host;
      while (p) {
        if (this._covProtected.has(p)) return false;
        const dot = p.indexOf('.');
        if (dot < 0) break;
        p = p.slice(dot + 1);
      }
    }
    if (/\/(?:recaptcha|adsense\/search)\/|\/cse\/element(?:\/|$)/i.test(urlNoQuery)) {
      return true;
    }
    if (/^https?:\/\/(?:www\.)?google\.[a-z.]+\/(?:pagead|ccm|ads|pcs\/activeview|recaptcha|js\/th|cse|adsense)(?:\/|$)/i.test(urlNoQuery)) {
      return true;
    }
    if (this._covVendorSuffixes) {
      let h = host;
      while (h) {
        if (this._covVendorSuffixes.has(h)) return true;
        const dot = h.indexOf('.');
        if (dot < 0) break;
        h = h.slice(dot + 1);
      }
    }
    return false;
  }

  // Keys follow the filename stack frames show (Source.url), since that is
  // what input reads and listener registrations carry. Script.url would
  // give the introducer instead, so a script another script inserted
  // landed under the inserting file. A one-hop srcScript, inlineScript or
  // importedModule tail names the file itself and is dropped. Dynamic
  // code keeps its tail plus `@<type>:<hash>`, and an http(s) sourceURL
  // is appended as ` =<url>` for reporting.
  _scriptCoverageUrl(s) {
    let file = '';
    let displayUrl = '';
    try {
      file = String(s.source.url || '');
      displayUrl = String(s.source.displayURL || '');
    } catch {}
    if (!file) file = String(s.url || '');
    // blob: and data: code (workers and chunks built at runtime) is keyed
    // by its origin and text: the blob UUID changes on every page and a
    // data: URL is the text itself. Stack frames are normalized the same.
    const opaque = /^blob:/.test(file) ? 'blob:' + this._blobOrigin(file) :
        (/^data:/.test(file) ? 'data:' : '');
    if (opaque) {
      let hash = '0';
      try {
        hash = this._covSourceHash(s.source) || '0';
      } catch {}
      return opaque + ' @' + opaque.slice(0, 4) + ':' + hash;
    }
    if (!/^https?:\/\//.test(displayUrl)) displayUrl = '';
    const sp = file.indexOf(' line ');
    const head = (sp >= 0 ? file.slice(0, sp) : file).split('#')[0];
    const tail = sp >= 0 ? file.slice(sp) : '';
    const dynKey = this._dynamicSourceKey(s.source);
    let key;
    if (dynKey) {
      key = head.split('?')[0] + tail + ' @' + dynKey;
    } else if (/^ line \d+ > (srcScript|inlineScript|importedModule)$/.test(tail)) {
      key = head;
    } else {
      key = head + tail;
    }
    return displayUrl ? key + ' =' + displayUrl : key;
  }

  _blobOrigin(file) {
    try {
      return new URL(file.slice(5).split(' ')[0]).origin;
    } catch {
      return '';
    }
  }

  // A page's URL keeps its fragment, which holds the route of a hash router.
  _pageUrlOf(raw) {
    return /^(?:blob|data):/.test(raw) ? this._stackFileUrl(raw) : raw;
  }

  _stackFileUrl(raw) {
    if (/^blob:/.test(raw)) return 'blob:' + this._blobOrigin(raw);
    if (/^data:/.test(raw)) return 'data:';
    const sp = raw.indexOf(' line ');
    return sp >= 0 ? raw.slice(0, sp).split('#')[0] + raw.slice(sp) : raw.split('#')[0];
  }

  _covDynTypes() {
    if (!this._covDynTypeSet) {
      this._covDynTypeSet = new Set(['eval', 'Function', 'GeneratorFunction',
          'AsyncFunction', 'AsyncGeneratorFunction', 'domTimer', 'eventHandler',
          'javascriptURL', 'injectedScript']);
    }
    return this._covDynTypeSet;
  }

  _dynamicSourceKey(src) {
    if (!src) return '';
    if (!this._covDynKeys) this._covDynKeys = new WeakMap();
    const cached = this._covDynKeys.get(src);
    if (cached !== undefined) return cached;
    let key = '';
    try {
      const type = String(src.introductionType || '');
      if (this._covDynTypes().has(type)) {
        const text = src.text;
        key = type + ':' + (typeof text === 'string' ? this._hashText(text) : '0');
      }
    } catch {}
    this._covDynKeys.set(src, key);
    return key;
  }

  _getCachedSourceLines(src) {
    if (!src) return null;
    if (this._covSourceCache.has(src)) return this._covSourceCache.get(src);
    let info = null;
    try {
      const text = src.text;
      if (typeof text === 'string' && text.length > 0 && text.length <= 4194304) {
        info = {
          startLine: src.startLine || 1,
          startColumn: src.startColumn || 1,
          lines: text.split(/\r\n|\r|\n/),
        };
      }
    } catch {}
    this._covSourceCache.set(src, info);
    return info;
  }

  _isSyntheticExitBreakpoint(srcInfo, lineNumber, columnNumber) {
    if (!srcInfo) return false;
    const localLine = lineNumber - srcInfo.startLine;
    if (localLine < 0 || localLine >= srcInfo.lines.length) return true;
    const lineText = srcInfo.lines[localLine];
    if (!lineText || !lineText.trim()) return true;
    const localCol = (localLine === 0 ? columnNumber - srcInfo.startColumn : columnNumber - 1);
    if (localCol < 0 || localCol >= lineText.length) return true;
    return lineText.charCodeAt(localCol) === 125;
  }

  _getCachedBreakpoints(s) {
    if (this._covBpCache.has(s)) return this._covBpCache.get(s);
    let bps = [];
    try {
      const srcInfo = this._getCachedSourceLines(s.source);
      // The flat form, [offset, line, column] per entry, avoids an
      // object per breakpoint; an older build returns objects.
      const raw = s.getPossibleBreakpoints(undefined, true);
      if (Array.isArray(raw)) {
        const flat = !raw.length || typeof raw[0] === 'number';
        const step = flat ? 3 : 1;
        for (let i = 0; i < raw.length; i += step) {
          const off = flat ? raw[i] : raw[i].offset;
          const ln = (flat ? raw[i + 1] : raw[i].lineNumber) || 0;
          const col = (flat ? raw[i + 2] : raw[i].columnNumber) || 0;
          if (ln <= 0) continue;
          if (this._isSyntheticExitBreakpoint(srcInfo, ln, col)) continue;
          bps.push({offset: off, lineNumber: ln, columnNumber: col});
        }
        if (bps.length > 1) {
          bps.sort((a, b) => a.offset - b.offset);
        }
      }
    } catch {}
    this._covBpCache.set(s, bps);
    return bps;
  }

  // A known function that never ran adds nothing, and neither can the
  // functions inside it, which exist only once it runs; this process read
  // them with their first copy. Such subtrees are left out of the walk.
  * _heldTree(held) {
    const seen = new Set();
    const stack = held.map((top) => [top, null]);
    while (stack.length) {
      const [sc, parentTotKey] = stack.pop();
      if (seen.has(sc)) continue;
      seen.add(sc);
      if (sc.format === 'wasm') {
        yield sc;
        continue;
      }
      try {
        const totKey = parentTotKey === null ? this._covTotKeyOf(sc) : parentTotKey;
        for (const child of sc.getChildScripts()) {
          if (totKey && this._covKnownNeverRan(child, totKey)) {
            this._covPrunedSubtrees = (this._covPrunedSubtrees || 0) + 1;
            continue;
          }
          stack.push([child, totKey]);
        }
      } catch (e) {
        this._logCoverageError('getChildScripts', e);
      }
      // Reading a lazy function can compile it and so create the functions
      // inside it, so the children are listed before the caller reads it.
      yield sc;
    }
  }

  // The per-URL-and-text key of a script's record, as the flush builds
  // it, or '' when the script is not recorded or its text has no hash.
  _covTotKeyOf(sc) {
    if (!this._covUrlCache) this._covUrlCache = new WeakMap();
    let rawUrl = this._covUrlCache.get(sc);
    if (rawUrl === undefined) {
      rawUrl = this._scriptCoverageUrl(sc);
      this._covUrlCache.set(sc, rawUrl);
    }
    if (!rawUrl || !/^(https?:\/\/|blob:https?:\/\/|data:)/.test(rawUrl)) return '';
    const url = rawUrl.split('#')[0];
    if (!url || this._shouldSkipCoverageUrl(url)) return '';
    const srcHash = this._covSourceHash(sc.source);
    return srcHash ? url.split('?')[0] + '#h=' + srcHash : '';
  }

  _covKnownNeverRan(sc, totKey) {
    if (typeof sc.getCoverageSum !== 'function' || sc.getCoverageSum()) return false;
    const fnSite = (sc.isFunction ? '' : 'top:') + (sc.startLine || 0) + ':' +
        (sc.startColumn || 0);
    return this._covKnownFns().has(totKey + '|' + fnSite);
  }

  // findScripts walks every script of the zone, which grows with each
  // page held alive; a global's held top-level scripts and their children
  // are the same recordable scripts at a fraction of the cost.
  // A global with nothing held
  // compiled no http(s), blob: or data: script since it became a
  // debuggee, so it has nothing to record.
  * _globalScripts(g) {
    if (this._covHeld && !this._covHeldPartial.has(g)) {
      yield* this._heldTree(this._covHeld.get(g) || []);
      if (this._covVerifyWalk) this._verifyHeldWalk(g);
      return;
    }
    try {
      yield* this._debugger.findScripts({global: g});
    } catch (e) {
      this._logCoverageError('findScripts', e);
    }
  }

  // Counts recordable scripts findScripts sees that no held tree
  // reaches, pruned or not; any miss sends the global to findScripts.
  _verifyHeldWalk(g) {
    try {
      const reach = new Set();
      const stack = (this._covHeld.get(g) || []).slice();
      while (stack.length) {
        const sc = stack.pop();
        if (reach.has(sc)) continue;
        reach.add(sc);
        if (sc.format === 'wasm') continue;
        for (const child of sc.getChildScripts()) stack.push(child);
      }
      let missed = 0;
      for (const sc of this._debugger.findScripts({global: g})) {
        if (reach.has(sc) || sc.format === 'wasm' || !this._covTotKeyOf(sc)) continue;
        missed++;
        if (missed <= 3) {
          this._logCoverageError('walk-miss', new Error(String(sc.url) + ' ' +
              sc.startLine + ':' + sc.startColumn + ' ' +
              (sc.source.introductionType || '') + (sc.isFunction ? ' fn' : ' top')));
        }
      }
      this._covWalkMisses = (this._covWalkMisses || 0) + missed;
      if (missed) this._covHeldPartial.add(g);
    } catch (e) {
      this._logCoverageError('walk-verify', e);
    }
  }

  _collectCoverageLines(globals) {
    const now = Date.now();
    let scripts;
    if (globals && globals.length) {
      scripts = globals.flatMap((g) => [...this._globalScripts(g)]);
    } else if (this._covHeld) {
      scripts = this._debugger.getDebuggees().flatMap((g) => [...this._globalScripts(g)]);
    } else {
      scripts = this._debugger.findScripts();
    }
    this._covLastScriptCount = scripts.length;
    const lines = this._coverageLinesOf(scripts, now);
    this._afterCollecting();
    return lines;
  }

  _afterCollecting() {
    this._covArmFreshGates();
    this._compactHeldScripts();
  }

  // The record lines of what `scripts` ran since they were last read. Every
  // line adds to those before it, so the scripts can come in any portions.
  _coverageLinesOf(scripts, now) {
    const byUrl = new Map();
    const sourceRefsOut = [];
    const workerSourcesOut = [];
    const tFound = Date.now();
    let pending = null;
    const finalize = () => {
      if (pending) this._covRecordFnTotals(pending);
      pending = null;
    };
    let procStart = 0;
    let procMs = 0;
    // High-resolution time spent in the coverage getters, against the
    // rest of the per-script work: [breakpoints, branches, blocks].
    const hr = typeof ChromeUtils !== 'undefined' && ChromeUtils.now ?
        () => ChromeUtils.now() : () => Date.now();
    const apiMs = [0, 0, 0, 0, 0, 0, 0, 0];
    let apiT = 0;
    // Stands for the static keys of a known function's copy, which the
    // first copy already sent: non-empty so live counts are read.
    const KNOWN_STATIC = [-1];
    let processed = 0;
    for (const s of scripts) {
      if (procStart) {
        procMs += Date.now() - procStart;
        procStart = 0;
      }
      if (s.format === 'wasm') {
        this._covWasmSkipped = (this._covWasmSkipped || 0) + 1;
        continue;
      }
      // One script that throws on an accessor must not abort the flush.
      try {
      if (!this._covUrlCache) this._covUrlCache = new WeakMap();
      let rawUrl = this._covUrlCache.get(s);
      if (rawUrl === undefined) {
        rawUrl = this._scriptCoverageUrl(s);
        this._covUrlCache.set(s, rawUrl);
      }
      if (!rawUrl || !/^(https?:\/\/|blob:https?:\/\/|data:)/.test(rawUrl)) {
        continue;
      }
      const url = rawUrl.split('#')[0];
      if (!url || this._shouldSkipCoverageUrl(url)) continue;
      apiT = hr();
      this._maybeSaveScriptSource(s, url, sourceRefsOut, workerSourcesOut);
      apiMs[4] += hr() - apiT;
      // Every execution bumps some count, so a script whose count sum is
      // unchanged since this runtime last read it has nothing new; its
      // keys are already in the sent sets. This makes idle flushes cheap.
      let covSum;
      if (typeof s.getCoverageSum === 'function') {
        if (!this._covScriptSums) this._covScriptSums = new WeakMap();
        apiT = hr();
        covSum = s.getCoverageSum();
        apiMs[5] += hr() - apiT;
        if (this._covScriptSums.has(s) && this._covScriptSums.get(s) === covSum) {
          this._covIdleSkipped = (this._covIdleSkipped || 0) + 1;
          continue;
        }
        this._covScriptSums.set(s, covSum);
      }
      procStart = Date.now();
      processed++;
      // One URL can serve several source texts (tag loaders, versions);
      // each text is its own record, so positions never mix across them.
      apiT = hr();
      const srcHash = this._covSourceHash(s.source);
      apiMs[3] += hr() - apiT;
      const totKey = url.split('?')[0] + (srcHash ? '#h=' + srcHash : '');
      let rec = byUrl.get(totKey);
      if (!rec) {
        rec = {
          url, hash: srcHash,
          fnSiteHit: new Map(),
          fnUncovMeta: new Map(),
          // Per function: static and newly hit blocks, branches and
          // columns as numbers; the merge builds the keys.
          fns: new Map(),
          lnAll: new Set(), lnHit: new Set(),
          offAll: new Set(), offHit: new Set(),
        };
        byUrl.set(totKey, rec);
      }
      const startLine = s.startLine || 0;
      const startCol = s.startColumn || 0;
      const isTopLevel = !s.isFunction;
      const fnSite = (isTopLevel ? 'top:' : '') + startLine + ':' + startCol;
      // Every page of a site loads the same bundles again as new scripts.
      // A function this process already read for this URL from the same
      // source text has its static keys sent and its totals stored, so a
      // copy that never ran adds nothing, and a copy that ran adds only
      // hits. A copy never ran when it has no counts (lazy, or never
      // entered) or its counts sum to 0 (compiled, for example by
      // findScripts, but never entered). The text is part of the key
      // because one URL can serve several versions, the URL because two
      // URLs can serve one.
      const knownKey = srcHash ? totKey + '|' + fnSite : '';
      const known = Boolean(knownKey) && this._covKnownFns().has(knownKey);
      if (known && !covSum) {
        this._covKnownSkipped = (this._covKnownSkipped || 0) + 1;
        continue;
      }
      if (!rec.fnSiteHit.has(fnSite)) {
        rec.fnSiteHit.set(fnSite, false);
      }
      apiT = hr();
      finalize();
      apiMs[6] += hr() - apiT;
      if (knownKey) this._covKnownFns().add(knownKey);
      const hitState = this._covHitStateFor(knownKey, s);
      let fnOut = rec.fns.get(fnSite);
      if (!fnOut) {
        fnOut = {site: fnSite, blkAll: null, brAll: null, colAll: null,
          blkHit: [], brHit: [], colHit: []};
        rec.fns.set(fnSite, fnOut);
      }
      pending = {totKey, fnSite, rec, hitState, staticCounts: [0, 0, 0]};
      // Breakpoint positions are read only when needed: for a function's
      // static keys, or to map blocks hit for the first time to columns.
      let bpsRead = null;
      const bpsOf = () => {
        if (!bpsRead) {
          apiT = hr();
          bpsRead = this._getCachedBreakpoints(s);
          apiMs[0] += hr() - apiT;
        }
        return bpsRead;
      };
      // A script's static keys (all blocks, branches, columns) never
      // change; once this runtime has read them they are in the sent sets
      // and the per-function totals, so later reads add only hits.
      if (!this._covStaticDone) this._covStaticDone = new WeakSet();
      const staticDone = this._covStaticDone.has(s) || known;
      this._covStaticDone.add(s);
      if (!staticDone) {
        const staticBps = bpsOf();
        const cols = new Set();
        for (let i = 0; i < staticBps.length; i++) {
          const bp = staticBps[i];
          if (bp.lineNumber > 0) {
            rec.lnAll.add(bp.lineNumber);
            cols.add(this._covColId(bp));
          }
        }
        fnOut.colAll = [...cols];
        pending.staticCounts[2] = cols.size;
      }
      if (typeof s.getBranchesCoverage === 'function') {
        // A known function's copy needs only its live counts.
        if (known && !this._covStaticBranchesCache.has(s)) {
          this._covStaticBranchesCache.set(s, KNOWN_STATIC);
        }
        const firstBr = !this._covStaticBranchesCache.has(s);
        let staticBranchIds = null;
        let liveBranches = null;
        if (firstBr) {
          try {
            apiT = hr();
            const rawBr = this._covBranchesFlat(s, false);
            if (rawBr && !staticDone) pending.droppedDecisions = rawBr.dropped || 0;
            apiMs[1] += hr() - apiT;
            if (rawBr) {
              staticBranchIds = [];
              for (let i = 0; i < rawBr.length; i += 3) {
                staticBranchIds.push(this._covBranchId(rawBr[i], rawBr[i + 1]));
              }
              liveBranches = rawBr;
            }
          } catch {}
          this._covStaticBranchesCache.set(s, staticBranchIds);
        } else {
          staticBranchIds = this._covStaticBranchesCache.get(s);
          if (staticBranchIds && staticBranchIds.length) {
            try {
              apiT = hr();
              liveBranches = this._covBranchesFlat(s, true);
              apiMs[1] += hr() - apiT;
            } catch {}
          }
        }
        if (staticBranchIds && !staticDone) {
          fnOut.brAll = staticBranchIds;
          pending.staticCounts[1] = staticBranchIds.length;
        }
        if (liveBranches && liveBranches.length) {
          for (let i = 0; i < liveBranches.length; i += 3) {
            if (liveBranches[i + 2] > 0) {
              const brId = this._covBranchId(liveBranches[i], liveBranches[i + 1]);
              if (!hitState.br.has(brId)) {
                hitState.br.add(brId);
                fnOut.brHit.push(brId);
              }
            }
          }
          if (srcHash && !this._covIsWorker) {
            apiT = hr();
            this._covNoteGateBranches(s, srcHash, liveBranches);
            apiMs[7] += hr() - apiT;
          }
        }
      }
      if (typeof s.getBlocksCoverage === 'function') {
        if (known && !this._covStaticBlocksCache.has(s)) {
          this._covStaticBlocksCache.set(s, KNOWN_STATIC);
        }
        const firstTime = !this._covStaticBlocksCache.has(s);
        let staticBlockOffsets = null;
        let liveBlocks = null;
        if (firstTime) {
          try {
            apiT = hr();
            const raw = this._covBlocksFlat(s, false);
            apiMs[2] += hr() - apiT;
            if (raw) {
              staticBlockOffsets = new Array(raw.length / 4);
              for (let i = 0; i < raw.length; i += 4) staticBlockOffsets[i / 4] = raw[i];
              liveBlocks = raw;
            }
          } catch {}
          this._covStaticBlocksCache.set(s, staticBlockOffsets);
        } else {
          staticBlockOffsets = this._covStaticBlocksCache.get(s);
          if (staticBlockOffsets) {
            try {
              apiT = hr();
              liveBlocks = this._covBlocksFlat(s, true);
              apiMs[2] += hr() - apiT;
            } catch {}
          }
        }
        if (staticBlockOffsets && !staticDone) {
          fnOut.blkAll = staticBlockOffsets;
          pending.staticCounts[0] = staticBlockOffsets.length;
        }
        let anyHit = false;
        // A block whose breakpoints were mapped while it ran to its end has
        // all its columns in the hit state; one that threw part way is
        // mapped again until it runs to its end.
        let needMap = false;
        // liveBlocks holds [offset, end, count, throwOffset or -1] per block.
        if (liveBlocks && liveBlocks.length) {
          for (let i = 0; i < liveBlocks.length; i += 4) {
            if (liveBlocks[i + 2] > 0) {
              const off = liveBlocks[i];
              anyHit = true;
              if (!hitState.blk.has(off)) {
                hitState.blk.add(off);
                fnOut.blkHit.push(off);
              }
              if (!hitState.mapped.has(off)) needMap = true;
            }
          }
          const bps = needMap ? bpsOf() : [];
          if (bps.length) {
            let bi = 0;
            for (let i = 0; i < bps.length; i++) {
              const bp = bps[i];
              if (bp.lineNumber <= 0) continue;
              while (bi < liveBlocks.length && liveBlocks[bi + 1] <= bp.offset) bi += 4;
              if (bi < liveBlocks.length) {
                const thr = liveBlocks[bi + 3];
                if (bp.offset >= liveBlocks[bi] && liveBlocks[bi + 2] > 0 &&
                    (thr < 0 || bp.offset <= thr)) {
                  const colId = this._covColId(bp);
                  if (!hitState.col.has(colId)) {
                    hitState.col.add(colId);
                    rec.lnHit.add(bp.lineNumber);
                    fnOut.colHit.push(colId);
                  }
                }
              }
            }
          }
          if (needMap) {
            for (let i = 0; i < liveBlocks.length; i += 4) {
              if (liveBlocks[i + 2] > 0 && liveBlocks[i + 3] < 0) hitState.mapped.add(liveBlocks[i]);
            }
          }
        }
        if (anyHit) {
          rec.fnSiteHit.set(fnSite, true);
          rec.fnUncovMeta.delete(fnSite);
        } else if (isTopLevel && s.isModule && bpsOf().length === 0) {
          rec.fnSiteHit.set(fnSite, true);
          rec.fnUncovMeta.delete(fnSite);
          if (staticBlockOffsets && staticBlockOffsets !== KNOWN_STATIC &&
              staticBlockOffsets.length === 1) {
            if (!hitState.blk.has(staticBlockOffsets[0])) {
              hitState.blk.add(staticBlockOffsets[0]);
              fnOut.blkHit.push(staticBlockOffsets[0]);
            }
          }
        } else if (!rec.fnSiteHit.get(fnSite) && !rec.fnUncovMeta.has(fnSite) &&
            rec.fnUncovMeta.size < 40) {
          rec.fnUncovMeta.set(fnSite, [s.displayName || '', startLine, startCol]);
        }
        continue;
      }
      let cov = null;
      try {
        cov = s.getOffsetsCoverage();
      } catch {}
      if (!cov || !cov.length) {
        // Exports-only ES modules have no post-prologue top-level statements
        // so SpiderMonkey omits ScriptCounts on the module root even after
        // the module was instantiated and evaluated.
        if (isTopLevel && s.isModule && bpsOf().length === 0) {
          rec.fnSiteHit.set(fnSite, true);
          rec.fnUncovMeta.delete(fnSite);
        } else if (!rec.fnSiteHit.get(fnSite) && !rec.fnUncovMeta.has(fnSite) &&
            rec.fnUncovMeta.size < 40) {
          rec.fnUncovMeta.set(fnSite, [s.displayName || '', startLine, startCol]);
        }
        continue;
      }
      let anyHit = false;
      const offCount = new Map();
      for (let i = 0; i < cov.length; i++) {
        const e = cov[i];
        const offId = e.offset !== undefined ? e.offset : i;
        const offKey = fnSite + ':' + offId;
        rec.offAll.add(offKey);
        const prev = offCount.get(offId) || 0;
        const c = e.count || 0;
        if (c > prev) offCount.set(offId, c);
        if (c > 0) {
          anyHit = true;
          rec.offHit.add(offKey);
        }
      }
      const offBps = bpsOf();
      for (let i = 0; i < offBps.length; i++) {
        const bp = offBps[i];
        if (bp.lineNumber <= 0) continue;
        if ((offCount.get(bp.offset) || 0) > 0) {
          const colId = this._covColId(bp);
          if (!hitState.col.has(colId)) {
            hitState.col.add(colId);
            rec.lnHit.add(bp.lineNumber);
            fnOut.colHit.push(colId);
          }
        }
      }
      if (anyHit) {
        rec.fnSiteHit.set(fnSite, true);
        rec.fnUncovMeta.delete(fnSite);
      } else if (!rec.fnSiteHit.get(fnSite) && !rec.fnUncovMeta.has(fnSite) &&
          rec.fnUncovMeta.size < 40) {
        rec.fnUncovMeta.set(fnSite, [s.displayName || '', startLine, startCol]);
      }
      } catch (e) {
        this._logCoverageError('script', e);
      }
    }
    finalize();
    if (procStart) procMs += Date.now() - procStart;
    this._covPhaseMs = [tFound - now, Date.now() - tFound, procMs, processed];
    this._covApiMs = apiMs.map((v) => Math.round(v));
    if (sourceRefsOut.length && !this._covIsWorker && this._covDir) {
      const pid = Services.appinfo ? Services.appinfo.processID : 0;
      this._appendCovFile('sm-sources-' + pid + '.jsonl', sourceRefsOut);
    }
    if (workerSourcesOut.length && this._covIsWorker && this._covWorkerEmitSources) {
      this._covWorkerEmitSources(workerSourcesOut);
    }
    if (!byUrl.size) return [];
    const lines = [];
    for (const [bare, rec] of byUrl) {
      const url = rec.url;
      // Idle scripts are skipped, so rec covers only the scripts read
      // this time. Counts come from the per-URL totals every script
      // has fed, so each record still states the whole URL.
      const tot = this._covUrlTotalsFor(bare);
      for (const ln of rec.lnAll) tot.lnAll.add(ln);
      for (const ln of rec.lnHit) tot.lnHit.add(ln);
      for (const [site, meta] of rec.fnUncovMeta) {
        if (tot.uncov.size < 40 && !(tot.fn.get(site) || {}).hit) tot.uncov.set(site, meta);
      }
      let fnHit = 0;
      const fnTotal = tot.fn.size;
      const sums = [0, 0, 0, 0, 0, 0, 0];
      for (const [site, v] of tot.fn) {
        if (v.hit) {
          fnHit++;
          tot.uncov.delete(site);
        }
        for (let i = 0; i < 7; i++) sums[i] += v.c[i] || 0;
      }
      let sent = this._covSent.get(bare);
      if (!sent) {
        sent = {
          maxFnHit: 0,
          maxFnTotal: 0,
          maxBlkHit: 0,
          maxBlkTotal: 0,
          maxBrHit: 0,
          maxBrTotal: 0,
          maxLnHit: 0,
          maxLnTotal: 0,
          maxColHit: 0,
          maxColTotal: 0,
          maxOffHit: 0,
          maxOffTotal: 0,
          sentFnAll: new Set(),
          sentFnHit: new Set(),
          nBlkAll: 0, nBlkHit: 0, nBrAll: 0, nBrHit: 0, nColAll: 0, nColHit: 0,
        };
        this._covSent.set(bare, sent);
      }
      const allFnDelta = [];
      const hitFnDelta = [];
      let fnTruncated = false;
      for (const [site, hit] of rec.fnSiteHit) {
        if (!sent.sentFnAll.has(site)) {
          if (sent.sentFnAll.size < 100000) {
            sent.sentFnAll.add(site);
            allFnDelta.push(site);
          } else {
            fnTruncated = true;
          }
        }
        if (hit && !sent.sentFnHit.has(site)) {
          if (sent.sentFnHit.size < 100000) {
            sent.sentFnHit.add(site);
            hitFnDelta.push(site);
          } else {
            fnTruncated = true;
          }
        }
      }
      if (fnTotal > 100000 || fnHit > 100000) fnTruncated = true;
      // Each function's static keys go out once and its hits as they
      // are first seen, as numbers; the per-URL caps bound the keys sent.
      const fnsOut = [];
      let blocksTruncated = false;
      let branchesTruncated = false;
      let colsTruncated = false;
      // Past a cap only the part that fits goes out, and the dimension is
      // marked truncated; the hits left out stay marked in the hit state,
      // so they are not offered again, and the totals of a truncated
      // dimension come from the per-function counts.
      const truncatedBy = {};
      const take = (arr, field, cap) => {
        if (!arr || !arr.length) return null;
        const room = cap - sent[field];
        if (arr.length > room) truncatedBy[field] = true;
        if (room <= 0) return null;
        const out = arr.length > room ? arr.slice(0, room) : arr;
        sent[field] += out.length;
        return out;
      };
      for (const f of rec.fns.values()) {
        const row = [f.site, take(f.blkAll, 'nBlkAll', 250000),
          take(f.brAll, 'nBrAll', 250000), take(f.colAll, 'nColAll', 250000),
          take(f.blkHit, 'nBlkHit', 250000), take(f.brHit, 'nBrHit', 250000),
          take(f.colHit, 'nColHit', 250000)];
        if (truncatedBy.nBlkAll || truncatedBy.nBlkHit) blocksTruncated = true;
        if (truncatedBy.nBrAll || truncatedBy.nBrHit) branchesTruncated = true;
        if (truncatedBy.nColAll || truncatedBy.nColHit) colsTruncated = true;
        if (row.some((x, i) => i > 0 && x)) fnsOut.push(row);
      }
      const blkTotal = sums[0];
      const blkHit = sums[1];
      const brTotal = sums[2];
      const brHit = sums[3];
      const lnHit = tot.lnHit.size;
      const lnTotal = tot.lnAll.size;
      const colTotal = sums[4];
      const colHit = sums[5];
      const offHit = rec.offHit.size;
      const offTotal = rec.offAll.size;
      const countGrew = fnHit > sent.maxFnHit || fnTotal > sent.maxFnTotal ||
          blkHit > sent.maxBlkHit || blkTotal > sent.maxBlkTotal ||
          brHit > sent.maxBrHit || brTotal > sent.maxBrTotal ||
          lnHit > sent.maxLnHit || lnTotal > sent.maxLnTotal ||
          colHit > sent.maxColHit || colTotal > sent.maxColTotal ||
          offHit > sent.maxOffHit || offTotal > sent.maxOffTotal;
      const hasDelta = allFnDelta.length > 0 || hitFnDelta.length > 0 || fnsOut.length > 0;
      if (!hasDelta && !countGrew) continue;
      if (fnHit > sent.maxFnHit) sent.maxFnHit = fnHit;
      if (fnTotal > sent.maxFnTotal) sent.maxFnTotal = fnTotal;
      if (blkHit > sent.maxBlkHit) sent.maxBlkHit = blkHit;
      if (blkTotal > sent.maxBlkTotal) sent.maxBlkTotal = blkTotal;
      if (brHit > sent.maxBrHit) sent.maxBrHit = brHit;
      if (brTotal > sent.maxBrTotal) sent.maxBrTotal = brTotal;
      if (lnHit > sent.maxLnHit) sent.maxLnHit = lnHit;
      if (lnTotal > sent.maxLnTotal) sent.maxLnTotal = lnTotal;
      if (colHit > sent.maxColHit) sent.maxColHit = colHit;
      if (colTotal > sent.maxColTotal) sent.maxColTotal = colTotal;
      if (offHit > sent.maxOffHit) sent.maxOffHit = offHit;
      if (offTotal > sent.maxOffTotal) sent.maxOffTotal = offTotal;
      const uncovFn = [];
      for (const meta of tot.uncov.values()) {
        uncovFn.push(meta);
        if (uncovFn.length >= 25) break;
      }
      const payload = {
        v: 4,
        engine: 'spidermonkey',
        scope: 'whole-script',
        url,
        fn: [fnHit, fnTotal],
        ln: [lnHit, lnTotal],
        col: [colHit, colTotal],
        uncovFn,
        ts: now,
      };
      if (rec.hash) payload.srcHash = rec.hash;
      if (blkTotal > 0) payload.block = [blkHit, blkTotal];
      if (brTotal > 0) payload.branch = [brHit, brTotal];
      if (sums[6] > 0) payload.brDropped = sums[6];
      if (offTotal > 0) payload.off = [offHit, offTotal];
      if (this._covIsWorker) payload.worker = true;
      if (hitFnDelta.length) payload.hitFn = hitFnDelta;
      if (allFnDelta.length) payload.allFn = allFnDelta;
      if (fnTruncated) payload.fnTruncated = true;
      // [fnSite, static blocks, static branches, static columns, hit blocks,
      // hit branches, hit columns]: block offsets, branch ids offset * 65536
      // + edge, column ids line * 2^24 + column (strings past those ranges).
      if (fnsOut.length) payload.fns = fnsOut;
      if (blocksTruncated) payload.blocksTruncated = true;
      if (branchesTruncated) payload.branchesTruncated = true;
      if (colsTruncated) payload.colsTruncated = true;
      lines.push(JSON.stringify(payload));
    }
    return lines;
  }

  _dumpCoverage(reason, globals, windows) {
    if (!this._covActive || this._covDisposed) return;
    const t0 = Date.now();
    this._covFlushReason = reason || '';
    try {
      this._finishSlicedWalks(globals);
      if (!this._covIsWorker && !(windows && !windows.length)) {
        this._maybeSaveDocuments(windows, reason === 'pagehide' || reason === 'dispose');
      }
      if (!this._covIsWorker && !(windows && !windows.length)) this._maybeSaveRouteManifests(windows);
      const t1 = Date.now();
      const fresh = this._collectCoverageLines(globals);
      this._logCoveragePerf(reason, t0, t1, fresh.length, Boolean(globals && globals.length));
      if (this._covIsWorker) {
        if (fresh.length && this._covWorkerEmit) this._covWorkerEmit(fresh);
        return;
      }
      if (!this._covDir) return;
      const pid = Services.appinfo ? Services.appinfo.processID : 0;
      this._appendCovFile('sm-' + pid + '.jsonl', fresh);
      this._covWriteGateLines(pid);
    } catch (e) {
      this._logCoverageError('dump', e);
    }
  }

  // A timer flush in slices: the same walk over all scripts, stopped when a
  // slice's time is up and continued when the page is idle. The longer a run
  // took, the longer the wait for the next.
  _startSlicedRun() {
    if (this._covRun || !this._covActive || this._covDisposed ||
        Date.now() < this._covNextRunAt) return;
    const run = {
      // The walks of the globals still to finish.
      walks: new Map(this._debugger.getDebuggees().map((g) => [g, this._globalScripts(g)])),
      started: Date.now(),
      docMs: 0, collectMs: 0, maxSliceMs: 0, slices: 0, scriptCount: 0, lines: 0,
    };
    try {
      this._maybeSaveDocuments();
      this._maybeSaveRouteManifests();
    } catch (e) {
      this._logCoverageError('slice', e);
    }
    run.docMs = Date.now() - run.started;
    this._covRun = run;
    this._queueSlice();
  }

  _queueSlice() {
    const run = this._covRun;
    ChromeUtils.idleDispatch((deadline) => {
      if (this._covRun !== run) return;
      // A flush of one global can have come between two slices.
      this._covFlushReason = 'timer';
      const ms = deadline.didTimeout ? 20 :
          Math.max(5, Math.min(25, deadline.timeRemaining()));
      this._runSlice(run.walks.keys(), ms);
      if (run.walks.size) this._queueSlice();
      else this._endSlicedRun();
    }, {timeout: 100});
  }

  // Continues the walks of `globals` for up to `ms`.
  _runSlice(globals, ms) {
    const run = this._covRun;
    const start = ChromeUtils.now();
    const portion = function* () {
      for (const g of globals) {
        const walk = run.walks.get(g);
        // Not for-of, which would close a walk left before its end.
        for (let step = walk && walk.next(); step && !step.done; step = walk.next()) {
          run.scriptCount++;
          yield step.value;
          if (ChromeUtils.now() - start >= ms) return;
        }
        run.walks.delete(g);
      }
    };
    try {
      const lines = this._coverageLinesOf(portion(), Date.now());
      run.lines += lines.length;
      const pid = Services.appinfo ? Services.appinfo.processID : 0;
      this._appendCovFile('sm-' + pid + '.jsonl', lines);
    } catch (e) {
      this._logCoverageError('slice', e);
      run.walks.clear();
    }
    const took = ChromeUtils.now() - start;
    run.slices++;
    run.collectMs += took;
    run.maxSliceMs = Math.max(run.maxSliceMs, took);
  }

  _endSlicedRun() {
    const run = this._covRun;
    this._covRun = null;
    const start = ChromeUtils.now();
    this._afterCollecting();
    const pid = Services.appinfo ? Services.appinfo.processID : 0;
    this._covWriteGateLines(pid);
    run.collectMs += ChromeUtils.now() - start;
    this._covNextRunAt = Date.now() + Math.min(10000, 20 * (run.docMs + run.collectMs));
    this._covLastScriptCount = run.scriptCount;
    this._logCoveragePerf('timer', run.started, run.started + run.docMs, run.lines, false, run);
  }

  // Any other flush first completes the walks in progress of the globals it
  // is about, or of all. A walk leaves out what lies inside a function
  // already read that never ran, so a new one would miss the functions this
  // one has yet to reach.
  _finishSlicedWalks(globals) {
    const run = this._covRun;
    if (!run) return;
    const unfinished = (globals && globals.length ? globals : [...run.walks.keys()])
        .filter((g) => run.walks.has(g));
    if (unfinished.length) this._runSlice(unfinished, Infinity);
    if (!run.walks.size) this._endSlicedRun();
  }

  // Sanitizer calls of a fixed list of libraries, which reach no Foxhound
  // sink, are recorded at their entry point. A source that names DOMPurify or
  // Angular's DomSanitizer gets a breakpoint on each function named
  // `sanitize`, set before the script runs.
  _hookSanitizers(script) {
    try {
      const source = script.source;
      if (!source) return;
      if (!this._covSanitizerSources) this._covSanitizerSources = new WeakSet();
      if (this._covSanitizerSources.has(source)) return;
      this._covSanitizerSources.add(source);
      const text = source.text;
      if (typeof text !== 'string' || text.length < 64) return;
      const kinds = [];
      if (text.indexOf('DOMPurify') >= 0 && text.indexOf('isSupported') >= 0) {
        kinds.push('DOMPurify.sanitize');
      }
      if (text.indexOf('bypassSecurityTrustHtml') >= 0) {
        kinds.push('Angular.DomSanitizer.sanitize');
      }
      if (!kinds.length) return;
      const handler = {hit: (frame) => this._onSanitizerHit(kinds, source, frame)};
      const stack = [script];
      let visited = 0;
      while (stack.length && visited < 200000) {
        const sc = stack.pop();
        visited++;
        let name = '';
        try {
          name = String(sc.displayName || '');
        } catch {}
        if (/(^|[.#/<])sanitize$/.test(name)) {
          try {
            const offsets = sc.getPossibleBreakpointOffsets();
            if (offsets && offsets.length) sc.setBreakpoint(offsets[0], handler);
          } catch {}
        }
        let kids = [];
        try {
          kids = sc.getChildScripts();
        } catch {}
        for (const k of kids) stack.push(k);
      }
    } catch (e) {
      this._logCoverageError('hookSanitizers', e);
    }
  }

  _onSanitizerHit(kinds, source, frame) {
    try {
      if (!this._covActive || this._covDisposed || !this._covDir) return undefined;
      const args = frame.arguments || [];
      let kind = kinds[0];
      let value = args[0];
      if (typeof args[0] === 'number' && kinds.indexOf('Angular.DomSanitizer.sanitize') >= 0) {
        kind = 'Angular.DomSanitizer.sanitize';
        value = args[1];
      } else if (kinds.indexOf('DOMPurify.sanitize') >= 0) {
        kind = 'DOMPurify.sanitize';
      }
      let tainted = false;
      if (typeof value === 'string') {
        try {
          tainted = Boolean(value.taint && value.taint.length);
        } catch {}
      }
      // The call site is the first frame outside the sanitizer function.
      let caller = frame.older;
      let hops = 0;
      while (caller && hops < 8 && caller.script && caller.script === frame.script) {
        caller = caller.older;
        hops++;
      }
      let url = '';
      let line = 0;
      let col = 0;
      if (caller && caller.script) {
        try {
          url = String(caller.script.url || (caller.script.source && caller.script.source.url) || '');
          const loc = caller.script.getOffsetLocation(caller.offset);
          line = loc.lineNumber || 0;
          col = loc.columnNumber || 0;
        } catch {}
      }
      if (!url) return undefined;
      const key = kind + '|' + url + '|' + line + '|' + col + '|' + (tainted ? 1 : 0);
      if (!this._covSanitizerSeen) this._covSanitizerSeen = new Set();
      if (this._covSanitizerSeen.has(key) || this._covSanitizerSeen.size >= 20000) return undefined;
      this._covSanitizerSeen.add(key);
      const pid = Services.appinfo ? Services.appinfo.processID : 0;
      this._appendCovFile('sm-sanitizers-' + pid + '.jsonl', [JSON.stringify({
        kind: 'sink_reach',
        engine: 'spidermonkey',
        sink: 'sanitizer:' + kind,
        siteUrl: this._stackFileUrl(url),
        line,
        col,
        tainted,
        worker: false,
      })]);
    } catch (e) {
      this._logCoverageError('sanitizerHit', e);
    }
    return undefined;
  }

  // A run-once script (top level, IIFE, static block) has no referrer after
  // it runs, so a GC before a flush would drop it and its counts. Hold each
  // new script, which also keeps its inner functions, until its own
  // global has been flushed for the last time. While held it stays
  // visible to findScripts like any live script.
  _installCovNewScriptHook() {
    this._covHeld = new Map();
    // Globals whose held list lost a script to the cap or to compaction,
    // so only findScripts sees all their scripts.
    this._covHeldPartial = new WeakSet();
    this._covHeldCount = 0;
    this._covHeldDropped = 0;
    try {
      this._debugger.onNewScript = (script) => this._covHoldScript(script);
    } catch (e) {
      this._logCoverageError('onNewScript', e);
    }
  }

  _covHoldScript(script) {
    // Only scripts a flush can record are worth holding; Playwright
    // evaluations and blob: or data: code would fill the cap.
    let file = '';
    try {
      file = String(script.source.url || script.url || '');
    } catch {}
    if (!/^(https?:|blob:https?:|data:)/.test(file)) return;
    if (!this._covIsWorker) {
      this._covPageOfScript(script);
      this._hookSanitizers(script);
      const tg = ChromeUtils.now();
      this._covArmGatesIn(script);
      this._covGateArmMs = (this._covGateArmMs || 0) + ChromeUtils.now() - tg;
    }
    let g = null;
    try {
      g = script.global;
    } catch {}
    if (this._covHeldCount >= 50000) {
      this._covHeldDropped++;
      if (g) this._covHeldPartial.add(g);
      return;
    }
    let list = this._covHeld.get(g);
    if (!list) {
      list = [];
      this._covHeld.set(g, list);
    }
    list.push(script);
    this._covHeldCount++;
  }

  // A page that never navigates (an SPA, an eval-heavy app) would hold
  // every script until the tab closes. Past a per-global threshold, let
  // go of dynamic code (eval, Function, timers) a flush has read after it
  // ran, newest first, only down to the threshold. Bundles and modules,
  // whose callbacks may still be pending, and code that has not run yet
  // stay held.
  _compactHeldScripts() {
    if (!this._covHeld || !this._covScriptSums) return;
    for (const [g, list] of this._covHeld) {
      let excess = list.length - 2000;
      if (excess <= 0) continue;
      const drop = new Set();
      for (let i = list.length - 1; i >= 0 && excess > 0; i--) {
        const sc = list[i];
        let dynamic = false;
        try {
          dynamic = Boolean(this._dynamicSourceKey(sc.source));
        } catch {}
        if (dynamic && this._covScriptSums.get(sc) > 0 &&
            !this._ranSinceRead(sc) && this._allChildrenRan(sc)) {
          drop.add(sc);
          excess--;
        }
      }
      if (drop.size && g) this._covHeldPartial.add(g);
      const keep = list.filter((sc) => !drop.has(sc));
      this._covHeldCount -= list.length - keep.length;
      this._covHeldReleased = (this._covHeldReleased || 0) + list.length - keep.length;
      this._covHeld.set(g, keep);
    }
  }

  // Between the slices of a run the page goes on, so a script can have counts
  // the run did not read.
  _ranSinceRead(sc) {
    return this._covSliced && this._covScriptSums.get(sc) !== sc.getCoverageSum();
  }

  // A closure the code left behind (a callback not yet called) is a child
  // that has not run; releasing its parent would let it be collected.
  _allChildrenRan(sc) {
    try {
      const stack = [...sc.getChildScripts()];
      while (stack.length) {
        const child = stack.pop();
        if (!((child.getCoverageSum() || 0) > 0) || this._ranSinceRead(child)) return false;
        stack.push(...child.getChildScripts());
      }
      return true;
    } catch {
      return false;
    }
  }

  _releaseHeldScripts(globals) {
    if (!this._covHeld) return;
    for (const g of globals) {
      const list = this._covHeld.get(g);
      if (!list) continue;
      this._covHeldCount -= list.length;
      this._covHeld.delete(g);
      // A global can outlive its last flush (an about:blank frame reused
      // for a same-origin document) and run the released scripts again.
      if (this._covHeldPartial) this._covHeldPartial.add(g);
    }
  }

  // Globals of earlier documents stay debuggees with no live context, so
  // every unscoped flush walked their scripts again (one tab grew from
  // 1 to 25 debuggees). Flush such globals once, then drop them.
  _pruneStaleDebuggees() {
    try {
      const live = new Set();
      for (const ctx of this._executionContexts.values()) {
        if (ctx._debuggee) live.add(ctx._debuggee);
      }
      const stale = this._debugger.getDebuggees().filter((d) => !live.has(d));
      if (!stale.length) return;
      this._dumpCoverage('prune', stale, []);
      this._releaseHeldScripts(stale);
      for (const d of stale) {
        try {
          this._debugger.removeDebuggee(d);
        } catch {}
      }
    } catch (e) {
      this._logCoverageError('prune', e);
    }
  }

  _covSourceHash(src) {
    if (!src) return '';
    if (!this._covHashBySource) this._covHashBySource = new WeakMap();
    let h = this._covHashBySource.get(src);
    if (h === undefined) {
      h = '';
      try {
        const text = src.text;
        if (typeof text === 'string' && text.length && text !== '[no source]' &&
            text.length <= 16777216) h = this._hashText(text);
        else if (typeof text === 'string' && text.length > 16777216) {
          this._covUnhashedTexts = (this._covUnhashedTexts || 0) + 1;
        }
      } catch {}
      this._covHashBySource.set(src, h);
    }
    return h;
  }

  // The hits of one function (URL, source text, position) that this
  // process has already put into a record, as numbers, so a copy of it on
  // a later page builds key strings only for hits that are new. Shared
  // like the sent sets; a script without a source hash keeps its own.
  // A breakpoint position as one number; columns past 2^24 (not seen in
  // practice, the longest line so far had 6.4 million) keep a string.
  // Block counts as a flat [offset, end, count, throwOffset or -1] array.
  // A build without the compact form returns objects, which are flattened.
  _covBlocksFlat(s, onlyExecuted) {
    const raw = s.getBlocksCoverage(onlyExecuted, true);
    if (!Array.isArray(raw) || !raw.length || typeof raw[0] === 'number') {
      return Array.isArray(raw) ? raw : null;
    }
    const flat = [];
    for (const b of raw) {
      flat.push(b.offset, b.end, b.count || 0, b.throwOffset === undefined ? -1 : b.throwOffset);
    }
    return flat;
  }

  // Branch counts as a flat [offset, edge, count] array, keeping dropped.
  _covBranchesFlat(s, onlyExecuted) {
    const raw = s.getBranchesCoverage(onlyExecuted, true);
    if (!Array.isArray(raw) || !raw.length || typeof raw[0] === 'number') {
      return Array.isArray(raw) ? raw : null;
    }
    const flat = [];
    for (const br of raw) {
      const cnts = Array.isArray(br.counts) ? br.counts : [];
      for (let k = 0; k < cnts.length; k++) flat.push(br.offset, k, cnts[k] || 0);
    }
    flat.dropped = raw.dropped;
    return flat;
  }

  // A branch edge as one number; a switch with 65,536 or more arms keeps
  // a string.
  _covBranchId(offset, k) {
    return k < 65536 ? offset * 65536 + k : offset + ':' + k;
  }

  _covColId(bp) {
    return bp.columnNumber < 16777216 ?
        bp.lineNumber * 16777216 + bp.columnNumber :
        bp.lineNumber + ':' + bp.columnNumber;
  }

  _covHitStateFor(knownKey, s) {
    if (!this._covHitStates) {
      if (this._covDir && !this._covIsWorker) {
        const store = globalThis.foxtrotCovHitStatesByDir ||
            (globalThis.foxtrotCovHitStatesByDir = new Map());
        if (!store.has(this._covDir)) store.set(this._covDir, new Map());
        this._covHitStates = store.get(this._covDir);
      } else {
        this._covHitStates = new Map();
      }
      this._covHitStatesByScript = new WeakMap();
    }
    const states = knownKey ? this._covHitStates : this._covHitStatesByScript;
    const key = knownKey || s;
    let st = states.get(key);
    if (!st) {
      st = {blk: new Set(), br: new Set(), col: new Set(), mapped: new Set()};
      states.set(key, st);
    }
    return st;
  }

  _covKnownFns() {
    if (!this._covKnownSet) {
      if (this._covDir && !this._covIsWorker) {
        const store = globalThis.foxtrotCovKnownByDir ||
            (globalThis.foxtrotCovKnownByDir = new Map());
        if (!store.has(this._covDir)) store.set(this._covDir, new Set());
        this._covKnownSet = store.get(this._covDir);
      } else {
        this._covKnownSet = new Set();
      }
    }
    return this._covKnownSet;
  }

  _covUrlTotalsFor(bare) {
    if (!this._covUrlTotals) {
      // Shared by the runtimes of one process, like the sent sets, so a
      // new page reuses what earlier pages already read.
      if (this._covDir && !this._covIsWorker) {
        const store = globalThis.foxtrotCovTotalsByDir ||
            (globalThis.foxtrotCovTotalsByDir = new Map());
        if (!store.has(this._covDir)) store.set(this._covDir, new Map());
        this._covUrlTotals = store.get(this._covDir);
      } else {
        this._covUrlTotals = new Map();
      }
    }
    let tot = this._covUrlTotals.get(bare);
    if (!tot) {
      tot = {fn: new Map(), lnAll: new Set(), lnHit: new Set(), uncov: new Map()};
      this._covUrlTotals.set(bare, tot);
    }
    return tot;
  }

  // Stores what one function contributed to its URL: blocks, branches
  // and columns (all and hit). A function seen in several realms keeps
  // the larger count of each.
  _covRecordFnTotals(p) {
    const tot = this._covUrlTotalsFor(p.totKey);
    const d = [p.staticCounts[0], 0, p.staticCounts[1], 0, p.staticCounts[2], 0];
    // Hits go into the record only once per function, so their counts
    // come from the function's hit state, which holds all of them.
    d[1] = p.hitState.blk.size;
    d[3] = p.hitState.br.size;
    d[5] = p.hitState.col.size;
    // Decisions no count can split, read with the static keys.
    d[6] = p.droppedDecisions || 0;
    const hit = Boolean(p.rec.fnSiteHit.get(p.fnSite));
    const prev = tot.fn.get(p.fnSite);
    if (!prev) {
      tot.fn.set(p.fnSite, {hit, c: d});
      return;
    }
    prev.hit = prev.hit || hit;
    for (let i = 0; i < 7; i++) if (d[i] > (prev.c[i] || 0)) prev.c[i] = d[i];
  }

  _logCoveragePerf(reason, t0, t1, lineCount, scoped, run) {
    if (!this._covDir || this._covIsWorker) return;
    const t2 = Date.now();
    try {
      const pid = Services.appinfo ? Services.appinfo.processID : 0;
      this._appendCovFile('sm-perf-' + pid + '.jsonl', [JSON.stringify({
        kind: 'dump', reason: reason || '', ts: t0,
        docMs: t1 - t0, collectMs: run ? Math.round(run.collectMs) : t2 - t1, lines: lineCount,
        ...(run ? {slices: run.slices, maxSliceMs: Math.round(run.maxSliceMs)} : {}),
        idleSkipped: this._covIdleSkipped || 0, wasmSkipped: this._covWasmSkipped || 0,
        knownSkipped: this._covKnownSkipped || 0,
        prunedSubtrees: this._covPrunedSubtrees || 0,
        walkMisses: this._covWalkMisses || 0,
        unhashedTexts: this._covUnhashedTexts || 0,
        writeFailures: this._covWriteFailures || 0,
        unwrittenDropped: this._covUnwrittenDropped || 0,
        phaseMs: this._covPhaseMs || null,
        apiMs: this._covApiMs || null,
        scoped: Boolean(scoped), scripts: this._covLastScriptCount || 0,
        debuggees: this._debugger.getDebuggees().length,
        held: this._covHeldCount || 0, heldDropped: this._covHeldDropped || 0,
        heldReleased: this._covHeldReleased || 0,
        gatesArmed: this._covGatesArmed || 0,
        gateArmMs: Math.round(this._covGateArmMs || 0),
        gateHitMs: Math.round(this._covGateHitMs || 0),
        contexts: this._executionContexts ? this._executionContexts.size : 0,
      })]);
    } catch {}
  }

  _logCoverageError(where, e) {
    if (this._covErrorCount === undefined) this._covErrorCount = 0;
    if (++this._covErrorCount > 50 || !this._covDir || this._covIsWorker) return;
    try {
      const pid = Services.appinfo ? Services.appinfo.processID : 0;
      this._appendCovFile('sm-errors-' + pid + '.jsonl', [JSON.stringify({
        kind: 'coverage_error', where, ts: Date.now(),
        message: String(e && e.message || e).slice(0, 500),
        stack: String(e && e.stack || '').slice(0, 2000),
      })]);
    } catch {}
  }

  // Gate operands. A conditional branch that ran with one side only is a
  // gate the page did not open. Its position is remembered per source
  // text, and the next copy of that text (the same bundle on a later page
  // or frame) gets a breakpoint there that reads, once, the variables named
  // around it. Shared by the runtimes of one process.
  _covGateStore() {
    return globalThis.foxtrotCovGates || (globalThis.foxtrotCovGates = {
      byHash: new Map(), lengths: new Set(), count: 0, done: new Set(),
    });
  }

  // flat holds [offset, edge, count] per edge, edges of one branch in a row.
  // A failure here must not cost the script its block coverage.
  _covNoteGateBranches(s, srcHash, flat) {
    const store = this._covGateStore();
    if (store.count >= 3000) return;
    try {
      for (let i = 0; i + 5 < flat.length; i += 3) {
        const off = flat[i];
        if (flat[i + 1] !== 0 || flat[i + 3] !== off || flat[i + 4] !== 1) continue;
        if (i + 6 < flat.length && flat[i + 6] === off) continue;
        if ((flat[i + 2] > 0) === (flat[i + 5] > 0)) continue;
        this._covRememberGate(s, srcHash, off, store);
        if (store.count >= 3000) return;
      }
    } catch (e) {
      this._logCoverageError('gateNote', e);
    }
  }

  // The interpreter fuses a comparison with the jump after it, so a
  // breakpoint on the jump never fires; the breakpoint goes on the nearest
  // statement or call position at or before it, where the operands already
  // hold their values.
  _covRememberGate(s, srcHash, jumpOff, store) {
    if (!this._covGateNoted) this._covGateNoted = new WeakMap();
    let noted = this._covGateNoted.get(s);
    if (!noted) {
      noted = new Set();
      this._covGateNoted.set(s, noted);
    }
    if (noted.has(jumpOff)) return;
    noted.add(jumpOff);
    let entry = store.byHash.get(srcHash);
    if (entry && entry.count >= 300) return;
    const bps = this._getCachedBreakpoints(s);
    const at = this._covBpIndexAtOrBefore(bps, jumpOff);
    if (at < 0) return;
    const bp = bps[at];
    const fnKey = (s.isFunction ? 'f' : 't') + s.sourceStart;
    const key = fnKey + ':' + bp.offset;
    if (entry && entry.keys.has(key)) return;
    if (!entry) {
      entry = {byFn: new Map(), starts: [], keys: new Set(), count: 0};
      store.byHash.set(srcHash, entry);
      store.lengths.add(Number(srcHash.slice(srcHash.lastIndexOf('-') + 1)));
    }
    entry.keys.add(key);
    const names = this._covGateNames(s.source, bp, this._covTestEnd(bps, at));
    if (!names.length) return;
    const t = {offset: bp.offset, line: bp.lineNumber, col: bp.columnNumber, names};
    let list = entry.byFn.get(fnKey);
    if (!list) {
      list = [];
      entry.byFn.set(fnKey, list);
      const at = this._covLowerBound(entry.starts, s.sourceStart);
      entry.starts.splice(at, 0, s.sourceStart);
    }
    list.push(t);
    entry.count++;
    store.count++;
    if (this._covGateTeardown()) return;
    this._covArmGate(s, srcHash, t);
    if (!this._covGateFresh) this._covGateFresh = new Set();
    this._covGateFresh.add(srcHash);
  }

  // A flush for a page going away arms nothing on that page.
  _covGateTeardown() {
    const r = this._covFlushReason;
    return r === 'pagehide' || r === 'destroy' || r === 'prune' || r === 'dispose';
  }

  // bps is sorted by offset. getOffsetLocation would rebuild the flow
  // graph of the whole script on every call.
  _covBpIndexAtOrBefore(bps, offset) {
    let lo = 0;
    let hi = bps.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (bps[mid].offset <= offset) lo = mid + 1;
      else hi = mid;
    }
    return lo - 1;
  }

  // The first position after the jump stands for the end of the test. A
  // position before the breakpoint (a loop test placed after its body)
  // says nothing about it.
  _covTestEnd(bps, at) {
    const bp = bps[at];
    const next = bps[at + 1];
    if (!next) return null;
    if (next.lineNumber > bp.lineNumber) return next;
    return next.lineNumber === bp.lineNumber && next.columnNumber >= bp.columnNumber ? next : null;
  }

  _covLowerBound(sorted, v) {
    let lo = 0;
    let hi = sorted.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (sorted[mid] < v) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  }

  // Identifiers near the breakpoint and the jump, nearest first, without
  // property names, callees, keywords and string contents.
  _covGateNames(source, bp, jump) {
    let text = '';
    try {
      text = source.text;
    } catch {}
    if (typeof text !== 'string' || !text.length) return [];
    const a = this._covTextIndex(source, text, bp.lineNumber, bp.columnNumber);
    if (a < 0) return [];
    const j = jump ? this._covTextIndex(source, text, jump.lineNumber, jump.columnNumber) : -1;
    const lo = Math.max(0, Math.min(a, j < 0 ? a : j) - 40);
    const hi = Math.min(text.length, Math.max(a, j) + 80, lo + 400);
    const win = text.slice(lo, hi).replace(/(["'`])(?:\\.|(?!\1)[^\\\n])*\1/g,
        (m) => ' '.repeat(m.length));
    const KEYWORDS = this._covGateKeywords();
    const dist = new Map();
    const re = /[A-Za-z_$][\w$]*/g;
    let m;
    while ((m = re.exec(win))) {
      const name = m[0];
      const at = m.index;
      const before = at > 0 ? win[at - 1] : (lo > 0 ? text[lo - 1] : '');
      if (/[\w$.]/.test(before) || KEYWORDS.has(name)) continue;
      if (at + name.length === win.length && /[\w$]/.test(text[hi] || '')) continue;
      if (/^\s*\(/.test(win.slice(at + name.length, at + name.length + 4))) continue;
      if (/\.\s+$/.test(win.slice(Math.max(0, at - 4), at))) continue;
      const d = Math.abs(lo + at - a);
      if (!dist.has(name) || dist.get(name) > d) dist.set(name, d);
    }
    return [...dist].sort((x, y) => x[1] - y[1]).slice(0, 10).map((e) => e[0]);
  }

  _covGateKeywords() {
    if (!this._covGateKw) {
      this._covGateKw = new Set(['if', 'else', 'return', 'typeof', 'instanceof', 'in',
        'of', 'new', 'delete', 'void', 'true', 'false', 'null', 'undefined', 'this',
        'var', 'let', 'const', 'function', 'class', 'switch', 'case', 'default',
        'break', 'continue', 'for', 'while', 'do', 'throw', 'try', 'catch', 'finally',
        'await', 'yield', 'async', 'super', 'import', 'export', 'NaN', 'Infinity']);
    }
    return this._covGateKw;
  }

  // A position as an index into its source text. An inline script's text
  // starts at its source's start line and column.
  _covTextIndex(source, text, line, col) {
    if (!this._covLineStarts) this._covLineStarts = new WeakMap();
    let starts = this._covLineStarts.get(source);
    if (!starts) {
      starts = [0];
      for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
      this._covLineStarts.set(source, starts);
    }
    const startLine = source.startLine || 1;
    const k = line - startLine;
    if (k < 0 || k >= starts.length) return -1;
    const c = col - 1 - (k === 0 ? (source.startColumn || 1) - 1 : 0);
    const idx = starts[k] + Math.max(0, c);
    return idx < text.length ? idx : -1;
  }

  _covGateUrl(sc) {
    try {
      return String(sc.url || (sc.source && sc.source.url) || '');
    } catch {
      return '';
    }
  }

  // The breakpoint offset is checked against its remembered position, so a
  // copy whose bytecode differs is left alone.
  _covArmGate(sc, srcHash, t) {
    if (!this._covGateArmed) this._covGateArmed = new WeakMap();
    let armed = this._covGateArmed.get(sc);
    if (armed && armed.has(t.offset)) return;
    const url = this._covGateUrl(sc);
    if (!url || this._covGateStore().done.has(url + '|' + t.line + '|' + t.col)) return;
    try {
      const bps = this._getCachedBreakpoints(sc);
      const loc = bps[this._covBpIndexAtOrBefore(bps, t.offset)];
      if (!loc || loc.offset !== t.offset) return;
      if (loc.lineNumber !== t.line || loc.columnNumber !== t.col) return;
      const handler = {hit: (frame) => {
        const t0 = ChromeUtils.now();
        this._onGateHit(sc, handler, t, url, srcHash, frame);
        this._covGateHitMs = (this._covGateHitMs || 0) + ChromeUtils.now() - t0;
        return undefined;
      }};
      sc.setBreakpoint(t.offset, handler);
      if (!armed) {
        armed = new Set();
        this._covGateArmed.set(sc, armed);
      }
      armed.add(t.offset);
      this._covGatesArmed = (this._covGatesArmed || 0) + 1;
    } catch {}
  }

  // Walks a script's functions down to those with remembered gates,
  // entering only functions whose source range holds one. A text whose
  // length no remembered text has is not hashed.
  _covArmGatesIn(top, onlyHashes) {
    const store = this._covGateStore();
    if (!store.byHash.size) return;
    let srcHash = '';
    try {
      const text = top.source.text;
      if (typeof text !== 'string' || !store.lengths.has(text.length)) return;
      srcHash = this._covSourceHash(top.source);
    } catch {}
    if (onlyHashes && !onlyHashes.has(srcHash)) return;
    const entry = srcHash ? store.byHash.get(srcHash) : null;
    if (!entry) return;
    const stack = [top];
    let visited = 0;
    while (stack.length && visited < 20000) {
      const sc = stack.pop();
      visited++;
      try {
        const list = entry.byFn.get((sc.isFunction ? 'f' : 't') + sc.sourceStart);
        if (list) for (const t of list) this._covArmGate(sc, srcHash, t);
        for (const kid of sc.getChildScripts()) {
          const start = kid.sourceStart;
          const at = this._covLowerBound(entry.starts, start);
          if (at < entry.starts.length && entry.starts[at] <= start + kid.sourceLength) {
            stack.push(kid);
          }
        }
      } catch {}
    }
  }

  // Copies of a text already held (other frames, the same page) get the
  // gates a flush just learned.
  _covArmFreshGates() {
    const fresh = this._covGateFresh;
    if (!fresh || !fresh.size) return;
    this._covGateFresh = null;
    if (!this._covHeld) return;
    const t0 = ChromeUtils.now();
    for (const list of this._covHeld.values()) {
      for (const top of list) this._covArmGatesIn(top, fresh);
    }
    this._covGateArmMs = (this._covGateArmMs || 0) + ChromeUtils.now() - t0;
  }

  // Records wait for the next flush, so a hit opens no file.
  _covWriteGateLines(pid) {
    if (!this._covGateLines || !this._covGateLines.length) return;
    const lines = this._covGateLines;
    this._covGateLines = [];
    this._appendCovFile('sm-gates-' + pid + '.jsonl', lines);
  }

  _onGateHit(sc, handler, t, url, srcHash, frame) {
    try {
      sc.clearBreakpoint(handler);
    } catch {}
    try {
      if (!this._covActive || this._covDisposed || !this._covDir) return undefined;
      const done = this._covGateStore().done;
      const key = url + '|' + t.line + '|' + t.col;
      if (done.has(key) || done.size >= 20000) return undefined;
      done.add(key);
      const operands = this._covReadOperands(frame, t.names);
      if (!this._covGateLines) this._covGateLines = [];
      this._covGateLines.push(JSON.stringify({
        kind: 'gate_operands',
        engine: 'spidermonkey',
        siteUrl: this._stackFileUrl(url),
        srcHash,
        line: t.line,
        col: t.col,
        operands,
      }));
    } catch (e) {
      this._logCoverageError('gateHit', e);
    }
    return undefined;
  }

  // Lookups in an object environment (with, the global object) can run
  // page getters and proxy traps, so the walk stops at the first one. The
  // global object gives only its own data properties.
  _covReadOperands(frame, names) {
    const found = new Map();
    const pending = new Set(names);
    let env = null;
    try {
      env = frame.environment;
    } catch {}
    for (let depth = 0; env && pending.size && depth < 64; depth++) {
      let bound;
      try {
        if (env.type !== 'declarative') {
          if (env.type === 'object' && !env.parent) {
            this._covReadGlobalOperands(env.object, pending, found);
          }
          break;
        }
        bound = env.names();
      } catch {
        break;
      }
      for (const name of bound) {
        if (!pending.delete(name)) continue;
        try {
          found.set(name, this._covDescribeOperand(name, env.getVariable(name)));
        } catch {}
      }
      try {
        env = env.parent;
      } catch {
        break;
      }
    }
    return names.filter((name) => found.has(name)).map((name) => found.get(name));
  }

  _covReadGlobalOperands(global, pending, found) {
    if (!global || global.isProxy) return;
    for (const name of pending) {
      try {
        const desc = global.getOwnPropertyDescriptor(name);
        if (desc && 'value' in desc) found.set(name, this._covDescribeOperand(name, desc.value));
      } catch {}
    }
  }

  // Reads no page getter and lists keys of plain objects only: arrays,
  // typed arrays and buffers can hold millions of indices, so they give
  // their length instead.
  _covDescribeOperand(name, v) {
    if (v === null) return {name, type: 'null'};
    const type = typeof v;
    if (type === 'undefined') return {name, type};
    if (type === 'string') {
      let tainted = false;
      try {
        tainted = Boolean(v.taint && v.taint.length);
      } catch {}
      return {name, type, value: v.slice(0, 60), tainted};
    }
    if (type !== 'object') return {name, type, value: String(v).slice(0, 60)};
    if (typeof v.getOwnPropertyNames !== 'function') {
      const why = v.uninitialized ? 'uninitialized' : v.optimizedOut ? 'optimized-out' : '';
      return {name, type: why || 'unavailable'};
    }
    if (v.callable) return {name, type: 'function'};
    const out = {name, type: 'object', class: String(v.class || '')};
    if (v.isProxy) return out;
    if (/(?:Array|ArrayBuffer|DataView)$/.test(out.class)) {
      const length = this._covOperandLength(v, out.class);
      if (length >= 0) out.length = length;
      return out;
    }
    if (out.class !== 'Object') return out;
    try {
      const keys = v.getOwnPropertyNames();
      out.keys = keys.slice(0, 20);
      if (keys.length > 20) out.keyCount = keys.length;
    } catch {}
    return out;
  }

  // An array keeps its length in an own data property. Typed arrays and
  // buffers keep it in a slot behind a prototype getter; this realm's
  // built-in getter reads the slot natively, so a getter the page put on
  // the object or its prototype never runs.
  _covOperandLength(v, cls) {
    try {
      if (cls === 'Array') {
        const desc = v.getOwnPropertyDescriptor('length');
        return desc && typeof desc.value === 'number' ? desc.value : -1;
      }
      const getters = this._covLengthGetters();
      const get = cls in getters ? getters[cls] : getters.TypedArray;
      const length = get ? get.call(v.unsafeDereference()) : -1;
      return typeof length === 'number' ? length : -1;
    } catch {
      return -1;
    }
  }

  _covLengthGetters() {
    if (!this._covLenGetters) {
      const getter = (ctor, key) => {
        try {
          return Object.getOwnPropertyDescriptor(ctor.prototype, key).get;
        } catch {
          return null;
        }
      };
      this._covLenGetters = {
        TypedArray: getter(Object.getPrototypeOf(Int8Array), 'length'),
        ArrayBuffer: getter(ArrayBuffer, 'byteLength'),
        SharedArrayBuffer: typeof SharedArrayBuffer === 'function' ?
            getter(SharedArrayBuffer, 'byteLength') : null,
        DataView: getter(DataView, 'byteLength'),
      };
    }
    return this._covLenGetters;
  }
};
