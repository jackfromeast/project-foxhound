/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/* Generated file, do not edit: the coverage merge code of foxtrot-cov
 * (src/merge.mjs), bundled by its build-devtools-panel/build.mjs. */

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

  // external/foxhound/build-devtools-panel/entry.mjs
  var entry_exports = {};
  __export(entry_exports, {
    mergeCoverageRecords: () => mergeCoverageRecords
  });

  // src/schema.mjs
  var SCHEMA_VERSION = 4;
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
      mechanism: "omni.ja Juggler hook -> getBlocksCoverage/getBranchesCoverage",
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

  // src/merge.mjs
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
  function mergeV8Records(records) {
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
      scripts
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
  function mergeSpiderMonkeyRecords(records) {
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
      scripts
    };
  }
  function mergeCoverageRecords(records) {
    const v8Records = [];
    const smRecords = [];
    const routesByEngine = { v8: /* @__PURE__ */ new Set(), spidermonkey: /* @__PURE__ */ new Set() };
    for (const rec of records) {
      if (!rec || typeof rec !== "object") continue;
      if (rec.kind === "route" && rec.url) routesByEngine[rec.engine]?.add(rec.url);
      if (rec.kind) continue;
      if (rec.engine === "v8") v8Records.push(rec);
      else if (rec.engine === "spidermonkey") smRecords.push(rec);
    }
    return {
      schemaVersion: SCHEMA_VERSION,
      engines: {
        ...v8Records.length ? { v8: mergeV8Records(v8Records) } : {},
        ...smRecords.length ? { spidermonkey: mergeSpiderMonkeyRecords(smRecords) } : {}
      },
      routes: {
        v8: [...routesByEngine.v8].sort(),
        spidermonkey: [...routesByEngine.spidermonkey].sort()
      }
    };
  }
  return __toCommonJS(entry_exports);
})();
