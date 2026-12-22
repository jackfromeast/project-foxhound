/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/* Generated file, do not edit: the coverage merge code of foxtrot-cov
 * (src/merge.mjs), bundled by its panel-merge/build.mjs without the static
 * analysis of scripts, which the panel does not show. */

var FoxhoundMerge = (() => {
  var __defProp = Object.defineProperty;
  var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __hasOwnProp = Object.prototype.hasOwnProperty;
  var __export = (target, all) => {
    for (var name in all)
      __defProp(target, name, { get: all[name], enumerable: true });
  };
  var __copyProps = (to, from, except, desc) => {
    if (from && typeof from === "object" || typeof from === "function") {
      for (let key of __getOwnPropNames(from))
        if (!__hasOwnProp.call(to, key) && key !== except)
          __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
    }
    return to;
  };
  var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

  // external/foxhound/panel-merge/entry.mjs
  var entry_exports = {};
  __export(entry_exports, {
    clearMemoryFiles: () => clearMemoryFiles,
    mergeCoverageRecords: () => mergeCoverageRecords,
    writeMemoryFile: () => writeMemoryFile
  });

  // external/foxhound/panel-merge/node-fs.mjs
  var files = /* @__PURE__ */ new Map();
  function writeMemoryFile(filePath, text) {
    files.set(filePath, text);
  }
  function clearMemoryFiles() {
    files.clear();
  }
  function existsSync(filePath) {
    if (files.has(filePath)) return true;
    const prefix = filePath.endsWith("/") ? filePath : `${filePath}/`;
    for (const name of files.keys()) {
      if (name.startsWith(prefix)) return true;
    }
    return false;
  }
  function readFileSync(filePath) {
    if (!files.has(filePath)) throw new Error(`no such file: ${filePath}`);
    return files.get(filePath);
  }

  // external/foxhound/panel-merge/node-path.mjs
  function join(...parts) {
    return parts.filter(Boolean).join("/").replace(/\/{2,}/g, "/");
  }
  var resolve = join;
  function dirname(filePath) {
    const index = filePath.lastIndexOf("/");
    return index > 0 ? filePath.slice(0, index) : "/";
  }
  function basename(filePath) {
    return filePath.slice(filePath.lastIndexOf("/") + 1);
  }
  var node_path_default = { join, resolve, dirname, basename };

  // src/schema.mjs
  var SCHEMA_VERSION = 3;
  var ENGINE_CAPABILITIES = Object.freeze({
    v8: Object.freeze({
      engine: "v8",
      browser: "Chromium",
      mechanism: "CDP Profiler.startPreciseCoverage + Debugger.getScriptSource + Acorn AST",
      protocol: "native-cdp",
      metrics: Object.freeze({
        functions: Object.freeze({
          supported: true,
          scope: "whole-script",
          unit: "function",
          includesLazyUncalled: true
        }),
        blocks: Object.freeze({
          supported: true,
          scope: "whole-script",
          unit: "basic-block-range",
          includesLazyUncalled: true
        }),
        bytes: Object.freeze({
          supported: true,
          scope: "whole-script",
          unit: "source-byte",
          includesLazyUncalled: true
        }),
        columns: Object.freeze({
          supported: true,
          scope: "whole-script",
          unit: "breakable-point",
          includesLazyUncalled: true
        }),
        lines: Object.freeze({
          supported: true,
          scope: "whole-script",
          unit: "executable-line",
          includesLazyUncalled: true
        }),
        bytecodeOffsets: Object.freeze({
          supported: false,
          scope: "unsupported",
          unit: "bytecode-offset",
          includesLazyUncalled: false
        }),
        trueBranches: Object.freeze({
          supported: false,
          scope: "approximated-via-block-ranges",
          unit: "edge",
          includesLazyUncalled: true
        })
      })
    }),
    spidermonkey: Object.freeze({
      engine: "spidermonkey",
      browser: "Foxhound (Gecko)",
      mechanism: "omni.ja Juggler + Gecko C++ hooks -> getBlocksCoverage/getBranchesCoverage + __inputreport + EventListenerManager",
      protocol: "privileged-chrome-hook",
      metrics: Object.freeze({
        functions: Object.freeze({
          supported: true,
          scope: "whole-script",
          unit: "function-site",
          includesLazyUncalled: true
        }),
        blocks: Object.freeze({
          supported: true,
          scope: "whole-script-cfg",
          unit: "cfg-basic-block",
          includesLazyUncalled: true
        }),
        branches: Object.freeze({
          supported: true,
          scope: "whole-script-cfg",
          unit: "branch-edge",
          includesLazyUncalled: true
        }),
        bytes: Object.freeze({
          supported: false,
          scope: "unsupported",
          unit: "source-byte",
          includesLazyUncalled: false
        }),
        columns: Object.freeze({
          supported: true,
          scope: "whole-script",
          unit: "breakable-point",
          includesLazyUncalled: true
        }),
        lines: Object.freeze({
          supported: true,
          scope: "whole-script",
          unit: "executable-line",
          includesLazyUncalled: true
        }),
        bytecodeOffsets: Object.freeze({
          supported: true,
          scope: "intra-called-fn",
          unit: "bytecode-offset",
          includesLazyUncalled: false
        }),
        trueBranches: Object.freeze({
          supported: true,
          scope: "whole-script-cfg",
          unit: "branch-edge",
          includesLazyUncalled: true
        }),
        securityInputs: Object.freeze({
          supported: true,
          scope: "whole-script-hybrid",
          unit: "input-site",
          includesLazyUncalled: true
        }),
        handlers: Object.freeze({
          supported: true,
          scope: "whole-script-funnel",
          unit: "event-listener",
          includesLazyUncalled: true
        })
      })
    })
  });
  function makeRatio(hit, total, scope) {
    const safeTotal = Math.max(0, Number(total) || 0);
    const safeHit = Math.min(safeTotal, Math.max(0, Number(hit) || 0));
    const pct = safeTotal > 0 ? Math.round(safeHit / safeTotal * 1e3) / 10 : null;
    return { hit: safeHit, total: safeTotal, pct, scope };
  }
  function normalizeScriptUrl(url) {
    return String(url ?? "").replace(/[?#].*$/, "");
  }
  function scriptKeyForRecord(rec) {
    const bare = normalizeScriptUrl(rec?.url ?? "");
    if (!bare) return "";
    if (rec?.engine === "v8" && rec?.inline && rec?.inlineKey) {
      return `${bare}#${rec.inlineKey}`;
    }
    if (rec?.srcHash) return `${bare}#h=${rec.srcHash}`;
    return bare;
  }
  function mergeSpans(spans) {
    if (!spans.length) return [];
    const sorted = spans.filter((s) => s[1] > s[0]).sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    if (!sorted.length) return [];
    const out = [[sorted[0][0], sorted[0][1]]];
    for (let i = 1; i < sorted.length; i++) {
      const prev = out[out.length - 1];
      const [a, b] = sorted[i];
      if (a <= prev[1]) prev[1] = Math.max(prev[1], b);
      else out.push([a, b]);
    }
    return out;
  }

  // external/foxhound/panel-merge/no-static.mjs
  var SINK_CLASS = Object.freeze({});
  function analyzeScriptStatic() {
    return {
      url: [],
      cookieStorage: [],
      crossContext: [],
      listeners: [],
      sinks: [],
      routes: [],
      chunks: [],
      links: []
    };
  }
  function scanHtmlInlineHandlers() {
    return [];
  }
  function registrableDomain(host) {
    return host;
  }
  function routeTemplateRegex() {
    return /(?!)/;
  }
  function templateOfRouteRegex() {
    return null;
  }
  function sinkKindOfRuntime() {
    return null;
  }

  // src/merge.mjs
  var STATIC_AST_CACHE = /* @__PURE__ */ new Map();
  var MAX_STATIC_CACHE = 2e3;
  var MAX_SITES_IN_REPORT = 500;
  var siteCap = MAX_SITES_IN_REPORT;
  var MAX_BRANCH_KEYS_IN_REPORT = 200;
  var MAX_COLUMN_KEYS_IN_REPORT = 600;
  function linesFromColSet(colSet) {
    const lines = /* @__PURE__ */ new Set();
    for (const ck of colSet) {
      const colon = ck.indexOf(":");
      const ln = Number(colon >= 0 ? ck.slice(0, colon) : ck);
      if (Number.isFinite(ln) && ln > 0) lines.add(ln);
    }
    return lines;
  }
  function mergeV8Records(records, extra = {}) {
    const byKey = /* @__PURE__ */ new Map();
    for (const rec of records) {
      const baseKey = scriptKeyForRecord(rec);
      if (!baseKey) continue;
      const key = rec.preCoverage ? `${baseKey}#pre` : baseKey;
      let acc = byKey.get(key);
      if (!acc) {
        acc = {
          key,
          url: normalizeScriptUrl(rec.url),
          inline: Boolean(rec.inline),
          inlineKey: String(rec.inlineKey ?? ""),
          srcHash: String(rec.srcHash ?? ""),
          allFn: /* @__PURE__ */ new Set(),
          hitFn: /* @__PURE__ */ new Set(),
          allCols: /* @__PURE__ */ new Set(),
          hitCols: /* @__PURE__ */ new Set(),
          hitSpans: [],
          maxFnHit: 0,
          maxFnTotal: 0,
          maxBlockHit: 0,
          maxBlockTotal: 0,
          maxBytesHit: 0,
          maxBytesTotal: 0,
          maxColHit: 0,
          maxColTotal: 0,
          maxLnHit: 0,
          maxLnTotal: 0,
          truncated: false,
          colsTruncated: false,
          preCoverageOf: rec.preCoverage ? baseKey : "",
          functionOnly: false,
          // Function keys from records taken before the driver had the
          // script's AST are V8 ranges of compiled functions only; once the AST
          // arrives the driver resends every function under AST keys.
          rawAllFn: /* @__PURE__ */ new Set(),
          rawHitFn: /* @__PURE__ */ new Set(),
          uncovFn: []
        };
        byKey.set(key, acc);
      }
      if (!acc.srcHash && rec.srcHash) acc.srcHash = String(rec.srcHash);
      const fnAll = rec.noAst ? acc.rawAllFn : acc.allFn;
      const fnHitSet = rec.noAst ? acc.rawHitFn : acc.hitFn;
      if (Array.isArray(rec.allFn)) {
        for (const k of rec.allFn) fnAll.add(k);
      }
      if (Array.isArray(rec.hitFn)) {
        for (const k of rec.hitFn) {
          fnHitSet.add(k);
          fnAll.add(k);
        }
      }
      if (Array.isArray(rec.allCols)) {
        for (const ck of rec.allCols) acc.allCols.add(ck);
      }
      if (Array.isArray(rec.hitCols)) {
        for (const ck of rec.hitCols) {
          acc.hitCols.add(ck);
          acc.allCols.add(ck);
        }
      }
      if (Array.isArray(rec.hitRanges) && rec.hitRanges.length) {
        acc.hitSpans.push(...rec.hitRanges);
      }
      if (Array.isArray(rec.fn)) {
        acc.maxFnHit = Math.max(acc.maxFnHit, Number(rec.fn[0]) || 0);
        acc.maxFnTotal = Math.max(acc.maxFnTotal, Number(rec.fn[1]) || 0);
      }
      if (Array.isArray(rec.block)) {
        acc.maxBlockHit = Math.max(acc.maxBlockHit, Number(rec.block[0]) || 0);
        acc.maxBlockTotal = Math.max(acc.maxBlockTotal, Number(rec.block[1]) || 0);
      }
      if (Array.isArray(rec.bytes)) {
        acc.maxBytesHit = Math.max(acc.maxBytesHit, Number(rec.bytes[0]) || 0);
        acc.maxBytesTotal = Math.max(acc.maxBytesTotal, Number(rec.bytes[1]) || 0);
      } else if (Array.isArray(rec.off)) {
        acc.maxBytesHit = Math.max(acc.maxBytesHit, Number(rec.off[0]) || 0);
        acc.maxBytesTotal = Math.max(acc.maxBytesTotal, Number(rec.off[1]) || 0);
      }
      if (Array.isArray(rec.col)) {
        acc.maxColHit = Math.max(acc.maxColHit, Number(rec.col[0]) || 0);
        acc.maxColTotal = Math.max(acc.maxColTotal, Number(rec.col[1]) || 0);
      }
      if (Array.isArray(rec.ln)) {
        acc.maxLnHit = Math.max(acc.maxLnHit, Number(rec.ln[0]) || 0);
        acc.maxLnTotal = Math.max(acc.maxLnTotal, Number(rec.ln[1]) || 0);
      }
      if (rec.truncated) acc.truncated = true;
      if (rec.colsTruncated) acc.colsTruncated = true;
      if (Array.isArray(rec.uncovFn)) acc.uncovFn = rec.uncovFn;
    }
    for (const acc of byKey.values()) {
      if (acc.allFn.size || !acc.rawAllFn.size) continue;
      acc.allFn = acc.rawAllFn;
      acc.hitFn = acc.rawHitFn;
      acc.noAst = true;
    }
    const textedUrls = /* @__PURE__ */ new Set();
    for (const acc of byKey.values()) {
      if (acc.key.includes("#h=")) textedUrls.add(acc.url);
    }
    let noAstDropped = 0;
    for (const [key, acc] of [...byKey]) {
      if (acc.noAst && key === acc.url && textedUrls.has(acc.url)) {
        byKey.delete(key);
        noAstDropped++;
      }
    }
    let totalFnHit = 0;
    let totalFnAll = 0;
    let totalBlockHit = 0;
    let totalBlockAll = 0;
    let totalBytesHit = 0;
    let totalBytesAll = 0;
    let totalColHit = 0;
    let totalColAll = 0;
    let totalLnHit = 0;
    let totalLnAll = 0;
    let anyCols = false;
    let anyLines = false;
    let functionOnlyScripts = 0;
    const scripts = [];
    for (const pre of [...byKey.values()].filter((a) => a.preCoverageOf)) {
      const precise = byKey.get(pre.preCoverageOf);
      if (!precise) {
        pre.functionOnly = true;
        continue;
      }
      byKey.delete(`${pre.preCoverageOf}#pre`);
      precise.preHitSpans = [...precise.preHitSpans ?? [], ...pre.hitSpans];
      if (!precise.allFn.size) continue;
      for (const k of pre.allFn) precise.allFn.add(k);
      for (const k of pre.hitFn) precise.hitFn.add(k);
    }
    for (const acc of byKey.values()) {
      const fnTotal = acc.truncated ? Math.max(acc.maxFnTotal, acc.allFn.size) : acc.allFn.size || acc.maxFnTotal;
      const fnHit = acc.truncated ? Math.max(acc.maxFnHit, acc.hitFn.size) : acc.allFn.size ? acc.hitFn.size : acc.maxFnHit;
      const mergedSpans = mergeSpans(acc.hitSpans);
      const spanBytesHit = mergedSpans.reduce((s, [a, b]) => s + (b - a), 0);
      const bytesTotal = Math.max(acc.maxBytesTotal, spanBytesHit);
      const bytesHit = acc.truncated ? Math.max(acc.maxBytesHit, spanBytesHit) : mergedSpans.length ? Math.max(spanBytesHit, acc.maxBytesHit) : acc.maxBytesHit;
      const blockTotal = acc.maxBlockTotal;
      const blockHit = Math.min(blockTotal, acc.maxBlockHit);
      const hasExactCols = !acc.colsTruncated && acc.allCols.size > 0;
      const colTotal = hasExactCols ? Math.max(acc.allCols.size, acc.maxColTotal) : Math.max(acc.maxColTotal, acc.hitCols.size);
      const colHit = hasExactCols ? acc.hitCols.size : Math.min(colTotal, Math.max(acc.maxColHit, acc.hitCols.size));
      const lnAllSet = hasExactCols ? linesFromColSet(acc.allCols) : null;
      const lnHitSet = hasExactCols ? linesFromColSet(acc.hitCols) : null;
      const lnTotal = lnAllSet && lnAllSet.size ? Math.max(lnAllSet.size, acc.maxLnTotal) : acc.maxLnTotal;
      const lnHit = lnHitSet && lnAllSet && lnAllSet.size ? lnHitSet.size : Math.min(lnTotal, acc.maxLnHit);
      totalFnHit += Math.min(fnTotal, fnHit);
      totalFnAll += fnTotal;
      if (acc.functionOnly) {
        functionOnlyScripts++;
        scripts.push({
          key: acc.preCoverageOf,
          url: acc.url,
          inline: acc.inline,
          ...acc.inlineKey ? { inlineKey: acc.inlineKey } : {},
          functions: makeRatio(fnHit, fnTotal, "whole-script"),
          blocks: null,
          bytes: null,
          columns: null,
          lines: null,
          bytecodeOffsets: null,
          functionOnly: true,
          uncovFn: acc.uncovFn
        });
        continue;
      }
      totalBlockHit += blockHit;
      totalBlockAll += blockTotal;
      totalBytesHit += Math.min(bytesTotal, bytesHit);
      totalBytesAll += bytesTotal;
      if (colTotal > 0) {
        anyCols = true;
        totalColHit += Math.min(colTotal, colHit);
        totalColAll += colTotal;
      }
      if (lnTotal > 0) {
        anyLines = true;
        totalLnHit += Math.min(lnTotal, lnHit);
        totalLnAll += lnTotal;
      }
      scripts.push({
        key: acc.key,
        url: acc.url,
        inline: acc.inline,
        ...acc.inlineKey ? { inlineKey: acc.inlineKey } : {},
        functions: makeRatio(fnHit, fnTotal, "whole-script"),
        blocks: makeRatio(blockHit, blockTotal, "whole-script"),
        bytes: makeRatio(bytesHit, bytesTotal, "whole-script"),
        columns: colTotal > 0 ? makeRatio(colHit, colTotal, "whole-script") : null,
        lines: lnTotal > 0 ? makeRatio(lnHit, lnTotal, "whole-script") : null,
        bytecodeOffsets: null,
        hitRangesCount: mergedSpans.length,
        uncovFn: acc.uncovFn,
        // Functions are the compiled ones only: the driver never got the AST.
        ...acc.noAst ? { noAst: true } : {}
      });
    }
    scripts.sort((a, b) => a.key.localeCompare(b.key));
    const staticSites = (extra.sourceRefRecords ?? []).length ? mergeV8StaticSites(byKey.values(), extra.sourceRefRecords, extra.sourcesDir ?? "") : null;
    return {
      engine: "v8",
      capabilities: ENGINE_CAPABILITIES.v8,
      scriptCount: scripts.length,
      // Scripts known only from best-effort counts: their functions count,
      // their blocks, bytes, lines and columns stay out of the totals.
      functionOnlyScripts,
      noAstDropped,
      noAstScripts: scripts.filter((x) => x.noAst).length,
      totals: {
        functions: makeRatio(totalFnHit, totalFnAll, "whole-script"),
        blocks: makeRatio(totalBlockHit, totalBlockAll, "whole-script"),
        bytes: makeRatio(totalBytesHit, totalBytesAll, "whole-script"),
        columns: anyCols ? makeRatio(totalColHit, totalColAll, "whole-script") : null,
        lines: anyLines ? makeRatio(totalLnHit, totalLnAll, "whole-script") : null,
        bytecodeOffsets: null
      },
      ...staticSites ?? {},
      scripts
    };
  }
  function hitSpansByText(accs) {
    const out = /* @__PURE__ */ new Map();
    for (const acc of accs) {
      if (!acc.srcHash) continue;
      let texts = out.get(acc.url);
      if (!texts) out.set(acc.url, texts = /* @__PURE__ */ new Map());
      const prev = texts.get(acc.srcHash) ?? { spans: [], preSpans: [], complete: true };
      if (acc.preCoverageOf) {
        texts.set(acc.srcHash, { ...prev, preSpans: mergeSpans([...prev.preSpans, ...acc.hitSpans]) });
      } else {
        texts.set(acc.srcHash, {
          spans: mergeSpans([...prev.spans, ...acc.hitSpans]),
          preSpans: mergeSpans([...prev.preSpans, ...acc.preHitSpans ?? []]),
          complete: prev.complete && !acc.truncated
        });
      }
    }
    return out;
  }
  function inSpans(spans, at) {
    let lo = 0;
    let hi = spans.length - 1;
    while (lo <= hi) {
      const mid = lo + hi >> 1;
      const [start, end] = spans[mid];
      if (at < start) hi = mid - 1;
      else if (at >= end) lo = mid + 1;
      else return true;
    }
    return false;
  }
  function lineStartsOf(sourcesDir, hash, cache) {
    if (cache.has(hash)) return cache.get(hash);
    let starts = null;
    const file = node_path_default.join(sourcesDir, `${hash}.js`);
    if (existsSync(file)) {
      const text = readFileSync(file, "utf8");
      starts = [0];
      for (let i = 0; i < text.length; i++) {
        if (text.charCodeAt(i) === 10) starts.push(i + 1);
      }
    }
    cache.set(hash, starts);
    return starts;
  }
  function siteRanInV8(site, spansByText, startLines, lineStarts) {
    const texts = spansByText.get(site.url);
    if (!texts) return void 0;
    const hashes = site.srcHashes ? site.srcHashes.filter((h) => texts.has(h)) : [...texts.keys()];
    let unknown = false;
    for (const h of hashes) {
      const starts = lineStarts(h);
      const startLine = startLines.get(`${site.url}|${h}`) ?? 1;
      const local = site.line - startLine;
      if (!starts || local < 0 || local >= starts.length) {
        unknown = true;
        continue;
      }
      const at = starts[local] + Math.max(0, site.col - 1);
      const { spans, preSpans, complete } = texts.get(h);
      if (inSpans(spans, at)) return true;
      if (!complete || inSpans(preSpans, at)) unknown = true;
    }
    return unknown || !hashes.length ? void 0 : false;
  }
  function mergeV8StaticSites(accs, sourceRefRecords, sourcesDir) {
    const parsed = analyzeCapturedSources(sourceRefRecords, sourcesDir);
    const spansByText = hitSpansByText(accs);
    const startLines = /* @__PURE__ */ new Map();
    for (const ref of sourceRefRecords) {
      if (ref?.kind === "source_ref" && ref.hash) {
        startLines.set(`${normalizeScriptUrl(ref.url ?? "")}|${ref.hash}`, Number(ref.startLine) || 1);
      }
    }
    const startsCache = /* @__PURE__ */ new Map();
    const lineStarts = (h) => lineStartsOf(sourcesDir, h, startsCache);
    const mark = (sites, flag) => sites.map((s) => {
      const ran = siteRanInV8(s, spansByText, startLines, lineStarts);
      return { ...s, [flag]: ran === true, ...ran === void 0 ? { unknown: true } : {} };
    });
    const category = (sites) => {
      const all = mark(sites.filter((s) => !s.heuristic), "hit");
      const counted = all.filter((s) => !s.unknown);
      const hit = counted.filter((s) => s.hit).length;
      const ordered = [...counted.filter((s) => !s.hit), ...counted.filter((s) => s.hit)];
      return {
        ...makeRatio(hit, counted.length, "whole-script-static-executed"),
        unknown: all.length - counted.length,
        keys: [...new Set(counted.filter((s) => s.hit && s.key).map((s) => String(s.key)))].sort(),
        sites: ordered.slice(0, siteCap),
        ...ordered.length > siteCap ? { sitesTruncated: true } : {}
      };
    };
    const allSinks = mark(parsed.sinks, "reached").map((s) => ({ ...s, sinkClass: SINK_CLASS[s.kind] ?? "other" }));
    const sinkSites = allSinks.filter((s) => !s.unknown);
    const byClass = {};
    for (const s of sinkSites) {
      const c = byClass[s.sinkClass] ?? (byClass[s.sinkClass] = { total: 0, reached: 0 });
      c.total++;
      if (s.reached) c.reached++;
    }
    const reached = sinkSites.filter((s) => s.reached).length;
    const orderedSinks = [...sinkSites.filter((s) => !s.reached), ...sinkSites.filter((s) => s.reached)];
    return {
      securityInputs: {
        url: category(parsed.url),
        cookieStorage: category(parsed.cookieStorage),
        crossContext: category(parsed.crossContext)
      },
      sinks: {
        ...makeRatio(reached, sinkSites.length, "whole-script-static-executed"),
        unknown: allSinks.length - sinkSites.length,
        byClass,
        sites: orderedSinks.slice(0, siteCap),
        ...orderedSinks.length > siteCap ? { sitesTruncated: true } : {}
      }
    };
  }
  function parseRegSite(regSite) {
    const raw = String(regSite ?? "");
    const m = /^(https?:\/\/.+?):(\d+)(?::(\d+))?$/.exec(raw);
    if (!m) return { url: normalizeScriptUrl(raw), line: 0, col: 0 };
    return {
      url: normalizeRuntimeSiteUrl(m[1]),
      line: Number(m[2]) || 0,
      col: Number(m[3]) || 0
    };
  }
  function normalizeInputSource(source) {
    const s = String(source ?? "");
    if (s.startsWith("WorkerLocation.")) return "location." + s.slice("WorkerLocation.".length);
    if (s === "Link") return "URL";
    return s;
  }
  function analyzeCapturedSources(sourceRefRecords, sourcesDir) {
    const out = {
      url: [],
      cookieStorage: [],
      crossContext: [],
      listeners: [],
      sinks: [],
      routes: [],
      chunks: [],
      links: []
    };
    if (!sourcesDir || !existsSync(sourcesDir) || !sourceRefRecords.length) {
      return out;
    }
    const seenRefs = /* @__PURE__ */ new Set();
    const sitesById = /* @__PURE__ */ new Map();
    const appendUnique = (arr, items, srcHash = "") => {
      for (const item of items) {
        const prev = sitesById.get(item.id);
        if (prev) {
          if (srcHash && prev.srcHashes && !prev.srcHashes.includes(srcHash)) {
            prev.srcHashes.push(srcHash);
          }
          continue;
        }
        const site = srcHash ? { ...item, srcHashes: [srcHash] } : { ...item };
        sitesById.set(item.id, site);
        arr.push(site);
      }
    };
    for (const ref of sourceRefRecords) {
      const hash = String(ref?.hash ?? "");
      const normUrl = normalizeScriptUrl(ref?.url ?? "");
      if (!hash || !normUrl) continue;
      if (ref.kind === "html_ref") {
        const refKey = `html|${normUrl}|${hash}`;
        if (seenRefs.has(refKey)) continue;
        seenRefs.add(refKey);
        const htmlPath = node_path_default.join(sourcesDir, `${hash}.html`);
        if (!existsSync(htmlPath)) continue;
        const cacheKey = `html|${hash}|${normUrl}`;
        let parsed = STATIC_AST_CACHE.get(cacheKey);
        if (!parsed) {
          try {
            parsed = scanHtmlInlineHandlers(readFileSync(htmlPath, "utf8"), normUrl);
            if (STATIC_AST_CACHE.size >= MAX_STATIC_CACHE) STATIC_AST_CACHE.clear();
            STATIC_AST_CACHE.set(cacheKey, parsed);
          } catch {
            parsed = [];
          }
        }
        appendUnique(out.listeners, parsed);
        continue;
      }
      if (ref.kind === "source_ref") {
        const startLine = Number(ref.startLine) || 1;
        const worker = Boolean(ref.worker);
        const refKey = `js|${normUrl}|${hash}|${startLine}|${worker ? 1 : 0}`;
        if (seenRefs.has(refKey)) continue;
        seenRefs.add(refKey);
        const jsPath = node_path_default.join(sourcesDir, `${hash}.js`);
        if (!existsSync(jsPath)) continue;
        const cacheKey = `js|${hash}|${normUrl}|${startLine}|${worker ? 1 : 0}`;
        let parsed = STATIC_AST_CACHE.get(cacheKey);
        if (!parsed) {
          try {
            parsed = analyzeScriptStatic(readFileSync(jsPath, "utf8"), {
              url: normUrl,
              startLine,
              worker
            });
            if (STATIC_AST_CACHE.size >= MAX_STATIC_CACHE) STATIC_AST_CACHE.clear();
            STATIC_AST_CACHE.set(cacheKey, parsed);
          } catch {
            parsed = {
              url: [],
              cookieStorage: [],
              crossContext: [],
              listeners: [],
              sinks: [],
              routes: [],
              chunks: [],
              links: []
            };
          }
        }
        appendUnique(out.url, parsed.url, hash);
        appendUnique(out.cookieStorage, parsed.cookieStorage, hash);
        appendUnique(out.crossContext, parsed.crossContext, hash);
        appendUnique(out.listeners, parsed.listeners, hash);
        appendUnique(out.sinks, parsed.sinks ?? [], hash);
        for (const r of parsed.routes ?? []) out.routes.push(r);
        for (const c of parsed.chunks ?? []) out.chunks.push(c);
        for (const l of parsed.links ?? []) out.links.push(l);
      }
    }
    return out;
  }
  var MATCH_COL_WINDOW = 40;
  var MATCH_LINE_WINDOW = 2;
  function normalizeRuntimeSiteUrl(url) {
    const raw = String(url ?? "");
    if (raw.startsWith("blob:")) {
      try {
        return `blob:${new URL(raw.slice(5).split(" ")[0]).origin}`;
      } catch {
        return "blob:";
      }
    }
    if (raw.startsWith("data:")) return "data:";
    const m = /^(\S+?)( line \d+ > .*)$/.exec(raw);
    if (!m) return normalizeScriptUrl(url);
    if (/^ line \d+ > (srcScript|inlineScript|importedModule)$/.test(m[2])) {
      return normalizeScriptUrl(m[1]);
    }
    return `${normalizeScriptUrl(m[1])}${m[2]}`;
  }
  function stackFileOfKey(key) {
    const eq = key.lastIndexOf(" =");
    const base = eq >= 0 ? key.slice(0, eq) : key;
    const at = base.lastIndexOf(" @");
    return normalizeScriptUrl(at >= 0 ? base.slice(0, at) : base);
  }
  function siteLineRan(site, hitLinesByText) {
    const texts = hitLinesByText?.get(site.url);
    if (!texts) return void 0;
    const hashes = site.srcHashes ? site.srcHashes.filter((h) => texts.has(h)) : [...texts.keys()];
    if (!hashes.length) return void 0;
    return hashes.some((h) => texts.get(h).has(site.line));
  }
  function pickHoldingSite(sites, loc, accept, pairedFlag, hitLinesByText) {
    let best = null;
    let bestSpan = Infinity;
    for (const s of sites) {
      if (stackFileOfKey(s.url) !== loc.url || !accept(s)) continue;
      if (!rangeHolds(s, loc.line, loc.col)) continue;
      const span = ((s.endLine ?? s.line) - s.line) * 1e6 + ((s.endCol ?? s.col) - s.col) + (s[pairedFlag] ? 0.5 : 0) + (siteLineRan(s, hitLinesByText) === false ? 0.25 : 0);
      if (span < bestSpan) {
        bestSpan = span;
        best = s;
      }
    }
    return best;
  }
  function pickNearestSite(sites, loc, accept, pairedFlag = "hit", hitLinesByText = null) {
    let best = null;
    let bestScore = Infinity;
    for (const s of sites) {
      if (stackFileOfKey(s.url) !== loc.url || !accept(s)) continue;
      const dLine = loc.line > 0 ? Math.abs(s.line - loc.line) : 0;
      if (dLine > MATCH_LINE_WINDOW) continue;
      if (dLine > 0 && s.endLine) continue;
      let dCol = 0;
      if (dLine === 0 && loc.line > 0 && loc.col > 0 && s.col > 0) {
        dCol = Math.abs(s.col - loc.col);
        if (dCol > MATCH_COL_WINDOW) continue;
      }
      const ran = siteLineRan(s, hitLinesByText) ?? true;
      const score = (ran ? 0 : 5e8) + dLine * 1e6 + dCol + (s[pairedFlag] ? 0.5 : 0);
      if (score < bestScore) {
        bestScore = score;
        best = s;
      }
    }
    return best;
  }
  function mergeInputCategory(category, staticSites, runtimeReads, hitLinesByText) {
    const sites = staticSites.map((s) => ({
      ...s,
      hit: false,
      dynamicOnly: false,
      runtimeHits: 0
    }));
    const keys = /* @__PURE__ */ new Set();
    const channels = /* @__PURE__ */ new Set();
    const seenRuntime = /* @__PURE__ */ new Set();
    const dynamicOnlySites = [];
    for (const r of runtimeReads) {
      if (r.category !== category) continue;
      const normUrl = normalizeRuntimeSiteUrl(r.siteUrl ?? r.frameUrl ?? "");
      if (!normUrl) continue;
      if (r.key !== null && r.key !== void 0 && String(r.key) !== "") {
        keys.add(String(r.key));
      }
      if (Array.isArray(r.names)) {
        for (const n of r.names) {
          if (n !== null && n !== void 0 && String(n) !== "") keys.add(String(n));
        }
      }
      if (r.channel) channels.add(String(r.channel));
      if (r.op === "property") continue;
      const line = Number(r.line) || 0;
      const col = Number(r.col) || 0;
      const srcNorm = normalizeInputSource(r.source);
      const op = String(r.op ?? "");
      const keyStr = r.key !== null && r.key !== void 0 ? String(r.key) : "";
      const rtKey = `${normUrl}|${line}|${col}|${srcNorm}|${op}`;
      if (seenRuntime.has(rtKey)) continue;
      seenRuntime.add(rtKey);
      const sameRead = (s) => normalizeInputSource(s.source) === srcNorm && !(s.key && keyStr && s.key !== keyStr);
      const loc = { url: normUrl, line, col };
      let matched = pickHoldingSite(sites, loc, sameRead, "hit", hitLinesByText) ?? pickNearestSite(sites, loc, sameRead, "hit", hitLinesByText);
      if (!matched && (srcNorm === "IndexedDB" || srcNorm === "cookieStore")) {
        for (const preferUnhit of [true, false]) {
          for (const s of sites) {
            if (preferUnhit && s.hit) continue;
            if (stackFileOfKey(s.url) !== normUrl) continue;
            if (normalizeInputSource(s.source) !== srcNorm) continue;
            if (s.key && keyStr && s.key !== keyStr) continue;
            matched = s;
            break;
          }
          if (matched) break;
        }
      }
      if (!matched && srcNorm === "URL") {
        matched = pickNearestSite(sites, { url: normUrl, line, col }, (s) => s.source === "URL" || s.source === "URLSearchParams", "hit", hitLinesByText);
      }
      if (matched) {
        matched.hit = true;
        matched.runtimeHits += 1;
      } else {
        dynamicOnlySites.push({
          id: `dyn|${category}|${rtKey}`,
          category,
          url: normUrl,
          line,
          col,
          source: String(r.source ?? ""),
          op,
          key: keyStr || null,
          expr: `<dynamic:${r.source}>`,
          hit: true,
          dynamicOnly: true,
          runtimeHits: 1
        });
      }
    }
    for (const s of sites) {
      if (!s.hit && s.source === "HashChangeEvent") {
        if (siteLineRan(s, hitLinesByText)) {
          s.hit = true;
          s.runtimeHits = 1;
        }
      }
    }
    const counted = sites.filter((s) => !s.heuristic);
    const heuristicHit = sites.filter((s) => s.heuristic && s.hit).length;
    const staticHit = counted.filter((s) => s.hit).length;
    const staticTotal = counted.length;
    const dynamicOnly = dynamicOnlySites.length;
    const ratio = makeRatio(staticHit, staticTotal, "whole-script-static");
    const hybrid = makeRatio(staticHit + dynamicOnly, staticTotal + dynamicOnly, "whole-script-hybrid");
    const allSites = [...dynamicOnlySites, ...sites];
    return {
      ...ratio,
      staticHit,
      staticTotal,
      dynamicOnly,
      heuristicHit,
      hybrid,
      keys: [...keys].sort(),
      ...category === "crossContext" ? { channels: [...channels].sort() } : {},
      sites: allSites.slice(0, siteCap),
      ...allSites.length > siteCap ? { sitesTruncated: true } : {}
    };
  }
  function rangeHolds(site, line, col) {
    const endLine = site.endLine ?? site.line;
    if (line < site.line || line > endLine) return false;
    if (line === site.line && col > 0 && col < site.col) return false;
    if (line === endLine && site.endCol && col > site.endCol) return false;
    return true;
  }
  function pickSinkSite(sites, loc, kind, hitLinesByText) {
    const sameKind = (s) => s.kind === kind;
    return pickHoldingSite(sites, loc, sameKind, "reached", hitLinesByText) ?? pickNearestSite(sites, loc, sameKind, "reached", hitLinesByText);
  }
  function inputOf(r) {
    return r?.attacker !== void 0 ? Boolean(r.attacker) : Boolean(r?.tainted);
  }
  var NON_URL_ARGS = /^(?:fetch\.body|fetch\.header|navigator\.sendBeacon\(body\)|XMLHttpRequest\.open\((?:username|password)\))/;
  function mergeSinks(staticSinks, sinkRecords, hitLinesByText) {
    const sites = staticSinks.map((s) => ({
      ...s,
      sinkClass: SINK_CLASS[s.kind] ?? "other",
      reached: false,
      withInput: false,
      dynamicOnly: false,
      runtimeSinks: []
    }));
    const byLoc = /* @__PURE__ */ new Map();
    for (const r of sinkRecords) {
      const name = String(r?.sink ?? "");
      if (!name || name.startsWith("sanitizer:")) continue;
      const url = normalizeRuntimeSiteUrl(r.siteUrl ?? "");
      if (!url) continue;
      const line = Number(r.line) || 0;
      const col = Number(r.col) || 0;
      const key = `${url}|${line}|${col}|${name}`;
      const prev = byLoc.get(key);
      if (prev) {
        if (inputOf(r)) prev.tainted = true;
        continue;
      }
      byLoc.set(key, {
        url,
        line,
        col,
        name,
        tainted: inputOf(r),
        worker: Boolean(r.worker)
      });
    }
    const dynamicByKey = /* @__PURE__ */ new Map();
    for (const rt of byLoc.values()) {
      const kind = sinkKindOfRuntime(rt.name);
      const matched = kind ? pickSinkSite(
        sites,
        { url: rt.url, line: rt.line, col: rt.col },
        kind,
        hitLinesByText
      ) : null;
      if (matched) {
        matched.reached = true;
        if (rt.tainted && !NON_URL_ARGS.test(rt.name)) matched.withInput = true;
        if (!matched.runtimeSinks.includes(rt.name)) matched.runtimeSinks.push(rt.name);
        continue;
      }
      const sinkKind = kind ?? rt.name.replace(/\([^)]*\)$/, "");
      const key = `${rt.url}|${rt.line}:${rt.col}|${sinkKind}`;
      const withInput = rt.tainted && !NON_URL_ARGS.test(rt.name);
      const prev = dynamicByKey.get(key);
      if (prev) {
        if (withInput) prev.withInput = true;
        if (!prev.runtimeSinks.includes(rt.name)) prev.runtimeSinks.push(rt.name);
        continue;
      }
      dynamicByKey.set(key, {
        id: `dyn|sink|${key}`,
        url: rt.url,
        line: rt.line,
        col: rt.col,
        kind: sinkKind,
        sinkClass: SINK_CLASS[sinkKind] ?? "other",
        reached: true,
        withInput,
        dynamicOnly: true,
        runtimeSinks: [rt.name]
      });
    }
    const dynamicOnlySites = [...dynamicByKey.values()];
    const byClass = {};
    const tally = (s) => {
      const c = byClass[s.sinkClass] ?? (byClass[s.sinkClass] = { total: 0, reached: 0, withInput: 0, dynamicOnly: 0 });
      c.total++;
      if (s.reached) c.reached++;
      if (s.withInput) c.withInput++;
      if (s.dynamicOnly) c.dynamicOnly++;
    };
    sites.forEach(tally);
    dynamicOnlySites.forEach(tally);
    const staticTotal = sites.length;
    const staticReached = sites.filter((s) => s.reached).length;
    const staticWithInput = sites.filter((s) => s.withInput).length;
    const dynamicOnly = dynamicOnlySites.length;
    const ordered = [
      ...sites.filter((s) => !s.reached),
      ...sites.filter((s) => s.reached && s.withInput),
      ...dynamicOnlySites,
      ...sites.filter((s) => s.reached && !s.withInput)
    ];
    const summary = {
      ...makeRatio(staticReached, staticTotal, "whole-script-static"),
      staticReached,
      staticTotal,
      withInput: makeRatio(staticWithInput, staticTotal, "whole-script-static"),
      dynamicOnly,
      dynamicOnlyWithInput: dynamicOnlySites.filter((s) => s.withInput).length,
      hybrid: makeRatio(
        staticReached + dynamicOnly,
        staticTotal + dynamicOnly,
        "whole-script-hybrid"
      ),
      byClass,
      sites: ordered.slice(0, siteCap),
      ...ordered.length > siteCap ? { sitesTruncated: true } : {}
    };
    return { summary, sites: [...sites, ...dynamicOnlySites] };
  }
  function rangeRan(site, r, hitColsByText) {
    const texts = hitColsByText.get(site.url);
    if (!texts) return void 0;
    const hashes = site.srcHashes ? site.srcHashes.filter((h) => texts.has(h)) : [...texts.keys()];
    if (!hashes.length) return void 0;
    for (const h of hashes) {
      for (const key of texts.get(h)) {
        const sep = key.indexOf(":");
        const line = Number(key.slice(0, sep));
        const col = Number(key.slice(sep + 1));
        if (line < r.line || line > r.endLine) continue;
        if (line === r.line && col < r.col) continue;
        if (line === r.endLine && col > r.endCol) continue;
        return true;
      }
    }
    return false;
  }
  var ASSIGNED_NAME = new RegExp(String.raw`(?<![\w$.])([A-Za-z_$][\w$]*)\s*` + String.raw`(?:\+\+|--|(?:[-+*/%&|^]|\*\*|<<|>>>?|&&|\|\||\?\?)?=(?!=))` + String.raw`|(?:\+\+|--)\s*([A-Za-z_$][\w$]*)`, "g");
  function identifiersOfGateText(text) {
    if (text.endsWith("\u2026")) return null;
    const bare = text.replace(/(["'`])(?:\\.|(?!\1)[^\\])*\1/g, " ");
    const names = new Set(bare.match(/(?<![\w$.])[A-Za-z_$][\w$]*/g) ?? []);
    for (const m of bare.matchAll(ASSIGNED_NAME)) names.delete(m[1] ?? m[2]);
    return names;
  }
  function gateOperandsByUrl(records) {
    const byUrl = /* @__PURE__ */ new Map();
    for (const r of records) {
      const url = normalizeRuntimeSiteUrl(r?.siteUrl ?? "");
      if (!url || !Array.isArray(r.operands)) continue;
      if (!byUrl.has(url)) byUrl.set(url, []);
      byUrl.get(url).push(r);
    }
    return byUrl;
  }
  function operandsOfGate(site, gate, operandsByUrl) {
    const recs = operandsByUrl.get(stackFileOfKey(site.url));
    if (!recs) return null;
    const range = {
      line: gate.line,
      col: gate.col,
      endLine: gate.testEnd.endLine,
      endCol: gate.testEnd.endCol
    };
    const names = identifiersOfGateText(gate.text);
    const byName = /* @__PURE__ */ new Map();
    for (const rec of recs) {
      if (site.srcHashes && rec.srcHash && !site.srcHashes.includes(rec.srcHash)) continue;
      if (!rangeHolds(range, Number(rec.line) || 0, Number(rec.col) || 0)) continue;
      for (const op of rec.operands) {
        if (typeof op?.name !== "string" || names && !names.has(op.name)) continue;
        if (!byName.has(op.name)) byName.set(op.name, op);
      }
    }
    return byName.size ? [...byName.values()] : null;
  }
  function mergeGates(sinkSites, hitColsByText, operandRecords = []) {
    const operandsByUrl = gateOperandsByUrl(operandRecords);
    const items = [];
    const byKind = {};
    let shut = 0;
    let notEntered = 0;
    let passedGuards = 0;
    let unknown = 0;
    let unrecordedShut = 0;
    let withOperands = 0;
    let partlyRan = 0;
    for (const s of sinkSites) {
      if (s.reached || s.dynamicOnly || !s.guards?.length) continue;
      if (rangeRan(s, {
        line: s.line,
        col: s.col,
        endLine: s.endLine ?? s.line,
        endCol: s.endCol ?? s.col
      }, hitColsByText)) {
        partlyRan++;
        continue;
      }
      let gate = null;
      let known = false;
      let passed = false;
      for (const g of s.guards) {
        const ranGuard = rangeRan(s, {
          line: g.line,
          col: g.col,
          endLine: g.testEnd.endLine,
          endCol: g.testEnd.endCol
        }, hitColsByText);
        if (ranGuard === void 0) break;
        known = true;
        const ranSide = g.side === "after-exit" ? rangeRan(
          s,
          { line: g.endLine, col: g.endCol, endLine: s.line, endCol: s.col },
          hitColsByText
        ) : rangeRan(s, g.sideRange, hitColsByText);
        if (ranGuard && !ranSide) {
          gate = g;
          break;
        }
        if (ranGuard && ranSide) passed = true;
      }
      if (!known) {
        unknown++;
        continue;
      }
      if (!gate) {
        if (passed) passedGuards++;
        else notEntered++;
        continue;
      }
      shut++;
      if (!gate.recorded) unrecordedShut++;
      byKind[gate.kind] = (byKind[gate.kind] ?? 0) + 1;
      const operands = operandsOfGate(s, gate, operandsByUrl);
      if (operands) withOperands++;
      items.push({
        sinkKind: s.kind,
        sinkClass: s.sinkClass,
        sink: `${s.url}:${s.line}:${s.col}`,
        gate: {
          text: gate.text,
          kind: gate.kind,
          recorded: gate.recorded,
          side: gate.side,
          site: `${s.url}:${gate.line}:${gate.col}`,
          ...operands ? { operands } : {}
        }
      });
    }
    return {
      shut,
      unrecordedShut,
      withOperands,
      notEntered,
      passedGuards,
      partlyRan,
      unknown,
      byKind,
      items: items.slice(0, siteCap)
    };
  }
  function bareLink(u) {
    const [base, frag = ""] = String(u).split("#");
    const route = frag.startsWith("/") ? `#${frag.split("?")[0]}` : "";
    return base.split("?")[0] + route;
  }
  function siteLinksOf(links, visitedUrls) {
    const origins = [];
    const domains = /* @__PURE__ */ new Set();
    for (const u of visitedUrls) {
      let url;
      try {
        url = new URL(u);
      } catch {
        continue;
      }
      if (url.protocol !== "http:" && url.protocol !== "https:") continue;
      if (!origins.includes(url.origin)) origins.push(url.origin);
      domains.add(registrableDomain(url.hostname));
    }
    const visitedBare = new Set(visitedUrls.map(bareLink));
    const byUrl = /* @__PURE__ */ new Map();
    for (const l of links) {
      let url = l.url;
      if (origins.length && url.startsWith("/")) {
        const path = bareLink(url);
        url = (origins.find((o) => visitedBare.has(o + path)) ?? origins[0]) + url;
      } else if (domains.size && !domains.has(registrableDomain(hostOfLink(url)))) {
        continue;
      }
      if (!byUrl.has(url)) {
        byUrl.set(url, { url, context: l.context, visited: visitedBare.has(bareLink(url)) });
      }
    }
    return [...byUrl.values()];
  }
  function hostOfLink(url) {
    try {
      return new URL(url).hostname;
    } catch {
      return "";
    }
  }
  var ROUTE_REGEX_OPS = /* @__PURE__ */ new Set(["test", "exec", "match", "matchAll", "search"]);
  var ROUTE_SEGMENT_OPS = /* @__PURE__ */ new Set(["StrictEq", "StrictNe", "Eq", "Ne", "switch"]);
  function mergeRoutes(staticRoutes, routeCompares, manifests, visitedUrls, links = []) {
    const paths = /* @__PURE__ */ new Set();
    for (const u of visitedUrls) {
      try {
        paths.add(new URL(u).pathname);
      } catch {
      }
    }
    const templates = /* @__PURE__ */ new Map();
    const add = (template, source, site, matched = false) => {
      if (!template || /[?\-_.=&]$/.test(template) || /^\/?_next\//.test(template)) return;
      const t = template.startsWith("/") ? template : `/${template}`;
      const key = t.toLowerCase().replace(/:[^/]+|\[[^\]]+\]/g, ":").replace(/\/+$/, "");
      let e = templates.get(key);
      if (!e) {
        e = { template: t, sources: [], entered: false, sites: [] };
        templates.set(key, e);
      } else if (source === "declared" && !e.sources.includes("declared")) {
        e.template = t;
      }
      if (!e.sources.includes(source)) e.sources.push(source);
      if (matched) e.entered = true;
      if (site && e.sites.length < 3) e.sites.push(site);
    };
    for (const r of staticRoutes) {
      if (r.full === "" || r.full === "/" || /^\/?\*+$/.test(r.full)) continue;
      add(r.full, "declared", `${r.url}:${r.line}:${r.col}`);
    }
    const segments = /* @__PURE__ */ new Map();
    for (const c of routeCompares) {
      const site = `${normalizeRuntimeSiteUrl(c.siteUrl ?? "")}:${c.line}:${c.col}`;
      const constant = String(c.constant ?? "");
      if (ROUTE_REGEX_OPS.has(c.op)) {
        add(templateOfRouteRegex(constant), "pattern", site, Boolean(c.matched));
      } else if (c.op === "startsWith" && /^\/[A-Za-z][\w-]*/.test(constant)) {
        add(constant.replace(/\/+$/, ""), "prefix", site, Boolean(c.matched));
      } else if (ROUTE_SEGMENT_OPS.has(c.op) && /^[A-Za-z][\w-]{1,63}$/.test(constant)) {
        const e = segments.get(constant) ?? { segment: constant, entered: false, sites: [] };
        const hit = c.op === "StrictNe" || c.op === "Ne" ? !c.matched : Boolean(c.matched);
        if (hit) e.entered = true;
        if (e.sites.length < 3 && !e.sites.includes(site)) e.sites.push(site);
        segments.set(constant, e);
      }
    }
    for (const m of manifests) {
      for (const page of m.pages ?? []) {
        if (page === "/" || page.startsWith("/_")) continue;
        add(page, String(m.source ?? "manifest"), m.pageUrl ?? "");
      }
    }
    for (const e of templates.values()) {
      if (e.entered) continue;
      const re = routeTemplateRegex(e.template);
      for (const p of paths) {
        if (re.test(p)) {
          e.entered = true;
          break;
        }
      }
    }
    for (const e of segments.values()) {
      if (e.entered) continue;
      for (const p of paths) {
        if (p.split("/").includes(e.segment)) {
          e.entered = true;
          break;
        }
      }
    }
    const list = [...templates.values()].sort((a, b) => Number(a.entered) - Number(b.entered) || a.template.localeCompare(b.template));
    const segList = [...segments.values()].sort((a, b) => Number(a.entered) - Number(b.entered) || a.segment.localeCompare(b.segment));
    const entered = list.filter((e) => e.entered).length;
    const linkList = siteLinksOf(links, visitedUrls).slice(0, siteCap);
    return {
      ...makeRatio(entered, list.length, "declared-and-tested-routes"),
      segments: makeRatio(
        segList.filter((e) => e.entered).length,
        segList.length,
        "tested-route-segments"
      ),
      templates: list.slice(0, siteCap),
      links: linkList,
      linksVisited: makeRatio(
        linkList.filter((l) => l.visited).length,
        linkList.length,
        "links-in-code"
      ),
      segmentList: segList.slice(0, siteCap)
    };
  }
  function mergeChunks(chunkUrls, scriptUrls) {
    const base = (u) => String(u).replace(/[?#].*$/, "").split("/").pop();
    const loaded = new Set(scriptUrls.map(base));
    const declared = [...new Set(chunkUrls)];
    const unloaded = declared.filter((u) => !loaded.has(base(u)));
    return {
      ...makeRatio(declared.length - unloaded.length, declared.length, "bundler-chunks"),
      unloaded: unloaded.slice(0, siteCap)
    };
  }
  function mergeSanitizerCalls(sinkRecords) {
    const calls = /* @__PURE__ */ new Map();
    for (const r of sinkRecords) {
      const name = String(r?.sink ?? "");
      if (!name.startsWith("sanitizer:")) continue;
      const parts = name.slice("sanitizer:".length).split(":");
      const sanitizer = parts[0] ?? "";
      const detail = parts.slice(1).join(":");
      const url = normalizeRuntimeSiteUrl(r.siteUrl ?? "");
      const line = Number(r.line) || 0;
      const col = Number(r.col) || 0;
      const key = `${sanitizer}|${detail}|${url}|${line}|${col}`;
      const prev = calls.get(key);
      if (prev) {
        if (inputOf(r)) prev.withInput = true;
        continue;
      }
      calls.set(key, { sanitizer, detail, url, line, col, withInput: inputOf(r) });
    }
    const all = [...calls.values()];
    const policies = all.filter((c) => c.sanitizer.startsWith("TrustedTypes."));
    const list = all.filter((c) => !c.sanitizer.startsWith("TrustedTypes.")).sort((a, b) => a.sanitizer.localeCompare(b.sanitizer) || a.url.localeCompare(b.url) || a.line - b.line || a.col - b.col);
    const bySanitizer = {};
    for (const c of list) {
      const b = bySanitizer[c.sanitizer] ?? (bySanitizer[c.sanitizer] = { sites: 0, withInput: 0 });
      b.sites++;
      if (c.withInput) b.withInput++;
    }
    const byPolicy = {};
    for (const c of policies) {
      const b = byPolicy[c.detail] ?? (byPolicy[c.detail] = { sites: 0, withInput: 0 });
      b.sites++;
      if (c.withInput) b.withInput++;
    }
    return {
      sites: list.length,
      withInput: list.filter((c) => c.withInput).length,
      bySanitizer,
      calls: list.slice(0, siteCap),
      trustedTypes: {
        sites: policies.length,
        withInput: policies.filter((c) => c.withInput).length,
        byPolicy
      }
    };
  }
  function mergeEventHandlers(staticListeners, handlerRecords) {
    const byKey = /* @__PURE__ */ new Map();
    for (const rec of handlerRecords) {
      const key = String(rec?.key ?? "");
      if (!key) continue;
      let item = byKey.get(key);
      if (!item) {
        item = {
          key,
          pageUrl: normalizeScriptUrl(rec.pageUrl ?? ""),
          eventType: String(rec.eventType ?? ""),
          regKind: String(rec.regKind ?? ""),
          targetKind: String(rec.targetKind ?? ""),
          capture: Boolean(rec.capture),
          once: Boolean(rec.once),
          passive: Boolean(rec.passive),
          worker: Boolean(rec.worker),
          handlerUrl: normalizeRuntimeSiteUrl(rec.handlerUrl ?? ""),
          handlerLine: Number(rec.handlerLine) || 0,
          handlerName: String(rec.handlerName ?? ""),
          wasBound: Boolean(rec.wasBound),
          regSite: String(rec.regSite ?? ""),
          target: String(rec.target ?? ""),
          targetText: String(rec.targetText ?? ""),
          registered: false,
          triggered: false,
          dynamicOnly: false
        };
        byKey.set(key, item);
      }
      if (rec.kind === "handler_register") {
        item.registered = true;
        if (rec.regSite && !item.regSite) item.regSite = String(rec.regSite);
        if (rec.target && !item.target) item.target = String(rec.target);
        if (rec.targetText && !item.targetText) item.targetText = String(rec.targetText);
      } else if (rec.kind === "handler_trigger") {
        item.registered = true;
        item.triggered = true;
      }
    }
    const staticItems = staticListeners.map((s) => ({
      ...s,
      registered: false,
      triggered: false
    }));
    const runtimeItems = [...byKey.values()];
    const callSites = /* @__PURE__ */ new Map();
    for (const rt of runtimeItems) {
      const siteKey = rt.regKind === "inline" ? `inline|${rt.handlerUrl}|${rt.targetKind}|${rt.eventType}|${rt.handlerName}` : rt.regSite ? `reg|${rt.regSite}` : `fn|${rt.handlerUrl}:${rt.handlerLine}|${rt.eventType}`;
      let site = callSites.get(siteKey);
      if (!site) {
        site = { key: siteKey, instances: [], triggered: false, matched: null };
        callSites.set(siteKey, site);
      }
      site.instances.push(rt);
      if (rt.triggered) site.triggered = true;
    }
    for (const site of callSites.values()) {
      const rt = site.instances[0];
      const eventTypes = new Set(site.instances.map((i) => i.eventType));
      const typeOk = (st) => st.regKind === rt.regKind && (st.eventType === "<dynamic>" || eventTypes.has(st.eventType));
      let matched = null;
      if (rt.regKind === "inline") {
        matched = staticItems.find((st) => typeOk(st) && !st.registered && st.url === rt.handlerUrl && (st.targetKind === rt.targetKind || st.handlerName && st.handlerName === rt.handlerName)) ?? staticItems.find((st) => typeOk(st) && st.url === rt.handlerUrl && (st.targetKind === rt.targetKind || st.handlerName && st.handlerName === rt.handlerName)) ?? null;
      } else {
        const regLoc = parseRegSite(rt.regSite);
        if (regLoc.url && regLoc.line > 0) {
          matched = pickNearestSite(staticItems, regLoc, typeOk, "registered");
        }
        if (!matched && rt.handlerUrl && rt.handlerName) {
          const handlerFile = normalizeRuntimeSiteUrl(rt.handlerUrl);
          matched = staticItems.find((st) => typeOk(st) && stackFileOfKey(st.url) === handlerFile && st.handlerName === rt.handlerName) ?? null;
        }
      }
      site.matched = matched;
      if (matched) {
        matched.registered = true;
        if (site.triggered) matched.triggered = true;
      } else {
        for (const i of site.instances) i.dynamicOnly = true;
      }
    }
    const byEventType = {};
    let triggeredCount = 0;
    let dynamicOnlyInstances = 0;
    for (const rt of runtimeItems) {
      if (rt.triggered) triggeredCount++;
      if (rt.dynamicOnly) dynamicOnlyInstances++;
      const ev = rt.eventType || "unknown";
      if (!byEventType[ev]) byEventType[ev] = { registered: 0, triggered: 0 };
      byEventType[ev].registered += 1;
      if (rt.triggered) byEventType[ev].triggered += 1;
    }
    const sitesList = [...callSites.values()];
    const dynamicOnlyCount = sitesList.filter((c) => !c.matched).length;
    const triggeredSites = sitesList.filter((c) => c.triggered).length;
    const matchedStaticCount = staticItems.filter((s) => s.registered).length;
    const registeredCount = runtimeItems.length;
    runtimeItems.sort((a, b) => a.key.localeCompare(b.key));
    const unregisteredStatic = staticItems.filter((s) => !s.registered).slice(0, siteCap);
    return {
      staticSites: makeRatio(matchedStaticCount, staticItems.length, "whole-script-static"),
      hybrid: makeRatio(
        matchedStaticCount + dynamicOnlyCount,
        staticItems.length + dynamicOnlyCount,
        "whole-script-hybrid"
      ),
      callSites: {
        registered: sitesList.length,
        triggered: makeRatio(triggeredSites, sitesList.length, "runtime-call-sites")
      },
      registered: makeRatio(registeredCount, registeredCount, "runtime-registered"),
      triggered: makeRatio(triggeredCount, registeredCount, "runtime-triggered"),
      dynamicOnly: dynamicOnlyCount,
      dynamicOnlyInstances,
      byEventType,
      items: runtimeItems.slice(0, siteCap),
      ...runtimeItems.length > siteCap ? { itemsTruncated: true } : {},
      unregisteredStatic
    };
  }
  function addFunctionRows(acc, rows) {
    const branchKey = (site, id) => typeof id === "number" ? `${site}:${Math.floor(id / 65536)}:${id % 65536}` : `${site}:${id}`;
    const colKey = (id) => typeof id === "number" ? `${Math.floor(id / 16777216)}:${id % 16777216}` : String(id);
    for (const row of rows) {
      if (!Array.isArray(row)) continue;
      const [site, blkAll, brAll, colAll, blkHit, brHit, colHit] = row;
      for (const off of blkAll ?? []) acc.allBlocks.add(`${site}:${off}`);
      for (const id of brAll ?? []) acc.allBranches.add(branchKey(site, id));
      for (const id of colAll ?? []) acc.allCols.add(colKey(id));
      for (const off of blkHit ?? []) {
        const key = `${site}:${off}`;
        acc.hitBlocks.add(key);
        acc.allBlocks.add(key);
      }
      for (const id of brHit ?? []) {
        const key = branchKey(site, id);
        acc.hitBranches.add(key);
        acc.allBranches.add(key);
      }
      for (const id of colHit ?? []) {
        const key = colKey(id);
        acc.hitCols.add(key);
        acc.allCols.add(key);
      }
    }
  }
  function mergeSpiderMonkeyRecords(records, extra = {}) {
    const byKey = /* @__PURE__ */ new Map();
    let defaultColScope = "intra-called-fn";
    for (const rec of records) {
      const key = scriptKeyForRecord(rec);
      if (!key) continue;
      const recScope = rec.scope === "whole-script" ? "whole-script" : "intra-called-fn";
      if (recScope === "whole-script") defaultColScope = "whole-script";
      let acc = byKey.get(key);
      if (!acc) {
        acc = {
          key,
          url: normalizeScriptUrl(rec.url),
          srcHash: String(rec.srcHash ?? ""),
          scope: recScope,
          allFn: /* @__PURE__ */ new Set(),
          hitFn: /* @__PURE__ */ new Set(),
          allBlocks: /* @__PURE__ */ new Set(),
          hitBlocks: /* @__PURE__ */ new Set(),
          allBranches: /* @__PURE__ */ new Set(),
          hitBranches: /* @__PURE__ */ new Set(),
          allCols: /* @__PURE__ */ new Set(),
          hitCols: /* @__PURE__ */ new Set(),
          maxFnHit: 0,
          maxFnTotal: 0,
          maxBlkHit: 0,
          maxBlkTotal: 0,
          maxBrHit: 0,
          maxBrTotal: 0,
          maxBrDropped: 0,
          maxLnHit: 0,
          maxLnTotal: 0,
          maxColHit: 0,
          maxColTotal: 0,
          maxOffHit: 0,
          maxOffTotal: 0,
          fnTruncated: false,
          blocksTruncated: false,
          branchesTruncated: false,
          colsTruncated: false,
          uncovBySite: /* @__PURE__ */ new Map()
        };
        byKey.set(key, acc);
      } else if (recScope === "whole-script") {
        acc.scope = "whole-script";
      }
      if (Array.isArray(rec.allFn)) {
        for (const k of rec.allFn) acc.allFn.add(k);
      }
      if (Array.isArray(rec.hitFn)) {
        for (const k of rec.hitFn) {
          acc.hitFn.add(k);
          acc.allFn.add(k);
        }
      }
      if (Array.isArray(rec.fns)) addFunctionRows(acc, rec.fns);
      if (Array.isArray(rec.allBlocks)) {
        for (const bk of rec.allBlocks) acc.allBlocks.add(bk);
      }
      if (Array.isArray(rec.hitBlocks)) {
        for (const bk of rec.hitBlocks) {
          acc.hitBlocks.add(bk);
          acc.allBlocks.add(bk);
        }
      }
      if (Array.isArray(rec.allBranches)) {
        for (const brk of rec.allBranches) acc.allBranches.add(brk);
      }
      if (Array.isArray(rec.hitBranches)) {
        for (const brk of rec.hitBranches) {
          acc.hitBranches.add(brk);
          acc.allBranches.add(brk);
        }
      }
      if (Array.isArray(rec.allCols)) {
        for (const ck of rec.allCols) acc.allCols.add(ck);
      }
      if (Array.isArray(rec.hitCols)) {
        for (const ck of rec.hitCols) {
          acc.hitCols.add(ck);
          acc.allCols.add(ck);
        }
      }
      if (Array.isArray(rec.fn)) {
        acc.maxFnHit = Math.max(acc.maxFnHit, Number(rec.fn[0]) || 0);
        acc.maxFnTotal = Math.max(acc.maxFnTotal, Number(rec.fn[1]) || 0);
      }
      if (Array.isArray(rec.block)) {
        acc.maxBlkHit = Math.max(acc.maxBlkHit, Number(rec.block[0]) || 0);
        acc.maxBlkTotal = Math.max(acc.maxBlkTotal, Number(rec.block[1]) || 0);
      }
      if (Array.isArray(rec.branch)) {
        acc.maxBrHit = Math.max(acc.maxBrHit, Number(rec.branch[0]) || 0);
        acc.maxBrTotal = Math.max(acc.maxBrTotal, Number(rec.branch[1]) || 0);
      }
      if (rec.brDropped) acc.maxBrDropped = Math.max(acc.maxBrDropped, Number(rec.brDropped) || 0);
      if (Array.isArray(rec.ln)) {
        acc.maxLnHit = Math.max(acc.maxLnHit, Number(rec.ln[0]) || 0);
        acc.maxLnTotal = Math.max(acc.maxLnTotal, Number(rec.ln[1]) || 0);
      }
      if (Array.isArray(rec.col)) {
        acc.maxColHit = Math.max(acc.maxColHit, Number(rec.col[0]) || 0);
        acc.maxColTotal = Math.max(acc.maxColTotal, Number(rec.col[1]) || 0);
      }
      if (Array.isArray(rec.off)) {
        acc.maxOffHit = Math.max(acc.maxOffHit, Number(rec.off[0]) || 0);
        acc.maxOffTotal = Math.max(acc.maxOffTotal, Number(rec.off[1]) || 0);
      }
      if (rec.fnTruncated) acc.fnTruncated = true;
      if (rec.blocksTruncated) acc.blocksTruncated = true;
      if (rec.branchesTruncated) acc.branchesTruncated = true;
      if (rec.colsTruncated || rec.hitColsTruncated) acc.colsTruncated = true;
      if (Array.isArray(rec.uncovFn)) {
        for (const meta of rec.uncovFn) {
          if (Array.isArray(meta)) acc.uncovBySite.set(`${meta[1]}:${meta[2]}`, meta);
        }
      }
    }
    let totalFnHit = 0;
    let totalFnAll = 0;
    let totalBlkHit = 0;
    let totalBlkAll = 0;
    let anyBlocks = false;
    let totalBrHit = 0;
    let totalBrAll = 0;
    let totalBrDropped = 0;
    let cappedScripts = 0;
    let cappedBlocks = 0;
    let anyBranches = false;
    let totalColHit = 0;
    let totalColAll = 0;
    let totalLnHit = 0;
    let totalLnAll = 0;
    let totalOffHit = 0;
    let totalOffAll = 0;
    let anyOffsets = false;
    const scripts = [];
    const hitLinesByText = /* @__PURE__ */ new Map();
    const hitColsByText = /* @__PURE__ */ new Map();
    for (const acc of byKey.values()) {
      const cappedDims = [
        ...acc.fnTruncated ? ["functions"] : [],
        ...acc.blocksTruncated ? ["blocks"] : [],
        ...acc.branchesTruncated ? ["branches"] : [],
        ...acc.colsTruncated ? ["columns", "lines"] : []
      ];
      const capped = cappedDims.length > 0;
      const fnTotal = acc.fnTruncated ? Math.max(acc.maxFnTotal, acc.allFn.size) : acc.allFn.size || acc.maxFnTotal;
      const fnHit = acc.fnTruncated ? Math.max(acc.maxFnHit, acc.hitFn.size) : acc.allFn.size ? acc.hitFn.size : acc.maxFnHit;
      const hasExactBlocks = !acc.blocksTruncated && acc.allBlocks.size > 0;
      const blkTotal = hasExactBlocks ? Math.max(acc.allBlocks.size, acc.maxBlkTotal) : Math.max(acc.maxBlkTotal, acc.hitBlocks.size);
      const blkHit = hasExactBlocks ? acc.hitBlocks.size : Math.min(blkTotal, Math.max(acc.maxBlkHit, acc.hitBlocks.size));
      const hasExactBranches = !acc.branchesTruncated && acc.allBranches.size > 0;
      const brTotal = hasExactBranches ? Math.max(acc.allBranches.size, acc.maxBrTotal) : Math.max(acc.maxBrTotal, acc.hitBranches.size);
      const brHit = hasExactBranches ? acc.hitBranches.size : Math.min(brTotal, Math.max(acc.maxBrHit, acc.hitBranches.size));
      const hasExactCols = !acc.colsTruncated && acc.allCols.size > 0;
      const colTotal = hasExactCols ? Math.max(acc.allCols.size, acc.maxColTotal) : Math.max(acc.maxColTotal, acc.hitCols.size);
      const colHit = hasExactCols ? acc.hitCols.size : Math.min(colTotal, Math.max(acc.maxColHit, acc.hitCols.size));
      const lnAllSet = hasExactCols ? linesFromColSet(acc.allCols) : null;
      const lnHitSet = hasExactCols ? linesFromColSet(acc.hitCols) : null;
      if (lnHitSet) {
        let texts = hitLinesByText.get(acc.url);
        if (!texts) hitLinesByText.set(acc.url, texts = /* @__PURE__ */ new Map());
        texts.set(acc.srcHash, lnHitSet);
        let cols = hitColsByText.get(acc.url);
        if (!cols) hitColsByText.set(acc.url, cols = /* @__PURE__ */ new Map());
        cols.set(acc.srcHash, acc.hitCols);
      }
      const lnTotal = lnAllSet && lnAllSet.size ? Math.max(lnAllSet.size, acc.maxLnTotal) : acc.maxLnTotal;
      const lnHit = lnHitSet && lnAllSet && lnAllSet.size ? lnHitSet.size : Math.min(lnTotal, acc.maxLnHit);
      const offTotal = acc.maxOffTotal;
      const offHit = Math.min(offTotal, acc.maxOffHit);
      totalFnHit += Math.min(fnTotal, fnHit);
      totalFnAll += fnTotal;
      if (blkTotal > 0) {
        anyBlocks = true;
        totalBlkHit += Math.min(blkTotal, blkHit);
        totalBlkAll += blkTotal;
      }
      if (brTotal > 0) {
        anyBranches = true;
        totalBrHit += Math.min(brTotal, brHit);
        totalBrAll += brTotal;
      }
      totalColHit += Math.min(colTotal, colHit);
      totalColAll += colTotal;
      totalLnHit += Math.min(lnTotal, lnHit);
      totalLnAll += lnTotal;
      if (offTotal > 0) {
        anyOffsets = true;
        totalOffHit += offHit;
        totalOffAll += offTotal;
      }
      scripts.push({
        key: acc.key,
        url: acc.url,
        inline: false,
        functions: makeRatio(fnHit, fnTotal, "whole-script"),
        blocks: blkTotal > 0 ? makeRatio(blkHit, blkTotal, "whole-script-cfg") : null,
        branches: brTotal > 0 ? makeRatio(brHit, brTotal, "whole-script-cfg") : null,
        // Decisions left out of branches because no count splits their edges.
        ...acc.maxBrDropped ? { branchesDropped: acc.maxBrDropped } : {},
        bytes: null,
        columns: makeRatio(colHit, colTotal, acc.scope),
        lines: makeRatio(lnHit, lnTotal, acc.scope),
        bytecodeOffsets: offTotal > 0 ? makeRatio(offHit, offTotal, "intra-called-fn") : null,
        uncovFn: [...acc.uncovBySite].filter(([site]) => !acc.hitFn.has(site)).slice(0, 25).map(([, meta]) => meta),
        // Past the per-URL key caps the totals come from per-function maxima,
        // not from exact key sets.
        ...capped ? { capped: cappedDims } : {},
        // Small scripts carry their branch edge keys (fnSite:offset:edge, edge
        // 0 = jump taken, 1 = fall through), so tests can check each edge.
        ...acc.allBranches.size > 0 && acc.allBranches.size <= MAX_BRANCH_KEYS_IN_REPORT ? {
          branchKeys: { all: [...acc.allBranches].sort(), hit: [...acc.hitBranches].sort() }
        } : {},
        // Likewise the hit statement positions (line:col) of small scripts.
        ...acc.allCols.size > 0 && acc.allCols.size <= MAX_COLUMN_KEYS_IN_REPORT ? {
          hitColumns: [...acc.hitCols].sort()
        } : {}
      });
      if (capped) cappedScripts++;
      totalBrDropped += acc.maxBrDropped;
      if (acc.blocksTruncated) cappedBlocks += blkTotal;
    }
    scripts.sort((a, b) => a.key.localeCompare(b.key));
    const sourceRefs = extra.sourceRefRecords ?? [];
    const inputReads = extra.inputReadRecords ?? [];
    const handlerRecs = extra.handlerRecords ?? [];
    const sinkRecs = extra.sinkRecords ?? [];
    const routeRecs = extra.routeRecords ?? [];
    const hasExtended = sourceRefs.length > 0 || inputReads.length > 0 || handlerRecs.length > 0 || sinkRecs.length > 0 || routeRecs.length > 0;
    let securityInputs = null;
    let handlers = null;
    let sinks = null;
    let sanitizers = null;
    let routes = null;
    let chunks = null;
    let gates = null;
    if (hasExtended) {
      const staticParsed = analyzeCapturedSources(sourceRefs, extra.sourcesDir ?? "");
      securityInputs = {
        url: mergeInputCategory("url", staticParsed.url, inputReads, hitLinesByText),
        cookieStorage: mergeInputCategory(
          "cookieStorage",
          staticParsed.cookieStorage,
          inputReads,
          hitLinesByText
        ),
        crossContext: mergeInputCategory(
          "crossContext",
          staticParsed.crossContext,
          inputReads,
          hitLinesByText
        )
      };
      const sinkMerge = mergeSinks(staticParsed.sinks, sinkRecs, hitLinesByText);
      handlers = mergeEventHandlers(staticParsed.listeners, handlerRecs);
      sinks = sinkMerge.summary;
      gates = mergeGates(sinkMerge.sites, hitColsByText, extra.gateOperandRecords ?? []);
      sanitizers = mergeSanitizerCalls(sinkRecs);
      routes = mergeRoutes(
        staticParsed.routes,
        routeRecs.filter((r) => r.kind === "route_compare"),
        routeRecs.filter((r) => r.kind === "route_manifest"),
        extra.visitedUrls ?? [],
        staticParsed.links
      );
      chunks = mergeChunks(staticParsed.chunks, scripts.map((sc) => sc.url ?? sc.key ?? ""));
    }
    return {
      engine: "spidermonkey",
      capabilities: ENGINE_CAPABILITIES.spidermonkey,
      scriptCount: scripts.length,
      capped: { scripts: cappedScripts, blocks: cappedBlocks },
      branchesDropped: totalBrDropped,
      totals: {
        functions: makeRatio(totalFnHit, totalFnAll, "whole-script"),
        blocks: anyBlocks ? makeRatio(totalBlkHit, totalBlkAll, "whole-script-cfg") : null,
        branches: anyBranches ? makeRatio(totalBrHit, totalBrAll, "whole-script-cfg") : null,
        bytes: null,
        columns: makeRatio(totalColHit, totalColAll, defaultColScope),
        lines: makeRatio(totalLnHit, totalLnAll, defaultColScope),
        bytecodeOffsets: anyOffsets ? makeRatio(totalOffHit, totalOffAll, "intra-called-fn") : null
      },
      ...securityInputs ? { securityInputs } : {},
      ...handlers ? { handlers } : {},
      ...sinks ? { sinks } : {},
      ...sanitizers ? { sanitizers } : {},
      ...gates ? { gates } : {},
      ...routes ? { routes } : {},
      ...chunks ? { chunks } : {},
      scripts
    };
  }
  function mergeCoverageRecords(records, options = {}) {
    siteCap = options.maxSites ?? MAX_SITES_IN_REPORT;
    const v8Records = [];
    const smRecords = [];
    const smInputReads = [];
    const smHandlers = [];
    const smSourceRefs = [];
    const smSinks = [];
    const smRoutes = [];
    const smGateOperands = [];
    const smPageUrls = /* @__PURE__ */ new Set();
    const v8SourceRefs = [];
    const routesByEngine = { v8: /* @__PURE__ */ new Set(), spidermonkey: /* @__PURE__ */ new Set() };
    for (const rec of records) {
      if (!rec || typeof rec !== "object") continue;
      if (rec.kind === "route" && rec.url) {
        if (rec.engine === "v8") routesByEngine.v8.add(rec.url);
        else if (rec.engine === "spidermonkey") routesByEngine.spidermonkey.add(rec.url);
        if (rec.engine === "spidermonkey" && !rec.subframe) smPageUrls.add(rec.url);
        continue;
      }
      if (rec.kind === "input_report" || rec.kind === "taint_report") continue;
      if (rec.kind === "input_read") {
        smInputReads.push(rec);
        continue;
      }
      if (rec.kind === "handler_register" || rec.kind === "handler_trigger") {
        smHandlers.push(rec);
        continue;
      }
      if (rec.kind === "source_ref" || rec.kind === "html_ref") {
        (rec.engine === "v8" ? v8SourceRefs : smSourceRefs).push(rec);
        continue;
      }
      if (rec.kind === "sink_reach") {
        smSinks.push(rec);
        continue;
      }
      if (rec.kind === "route_compare" || rec.kind === "route_manifest") {
        smRoutes.push(rec);
        continue;
      }
      if (rec.kind === "gate_operands") {
        smGateOperands.push(rec);
        continue;
      }
      if (rec.engine === "v8") v8Records.push(rec);
      else if (rec.engine === "spidermonkey") smRecords.push(rec);
    }
    const engines = {};
    if (v8Records.length) {
      engines.v8 = mergeV8Records(v8Records, {
        sourceRefRecords: v8SourceRefs,
        sourcesDir: options.sourcesDir ?? ""
      });
    }
    if (smRecords.length || smInputReads.length || smHandlers.length || smSourceRefs.length || smSinks.length || smRoutes.length) {
      engines.spidermonkey = mergeSpiderMonkeyRecords(smRecords, {
        inputReadRecords: smInputReads,
        handlerRecords: smHandlers,
        sinkRecords: smSinks,
        routeRecords: smRoutes,
        gateOperandRecords: smGateOperands,
        visitedUrls: [...smPageUrls],
        sourceRefRecords: smSourceRefs,
        sourcesDir: options.sourcesDir ?? ""
      });
    }
    return {
      schemaVersion: SCHEMA_VERSION,
      engines,
      routes: {
        v8: [...routesByEngine.v8].sort(),
        spidermonkey: [...routesByEngine.spidermonkey].sort()
      }
    };
  }
  return __toCommonJS(entry_exports);
})();
