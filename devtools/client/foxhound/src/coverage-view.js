/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
"use strict";

// Renders the scripts of a merged coverage report as a tree of domains,
// directories and scripts, as the Debugger lists sources. A metric of a
// script is a ratio {hit, total}, or null when the engine gave none.

const dom = require("resource://devtools/client/shared/vendor/react-dom-factories.js");

const METRICS = [
  ["functions", "Functions"],
  ["lines", "Lines"],
  ["branches", "Branch edges"],
  ["blocks", "Basic blocks"],
];

function percent(ratio) {
  return ratio?.total
    ? `${((ratio.hit / ratio.total) * 100).toFixed(1)}%`
    : "none";
}

function counts(ratio) {
  return ratio ? `${ratio.hit} / ${ratio.total}` : "0 / 0";
}

function shortUrl(url) {
  const path = url.split(/[?#]/)[0];
  return path.slice(path.lastIndexOf("/") + 1) || url;
}

// The domain and the path segments a script is listed under, and its own
// name. A page's inline scripts carry the page's URL, so a URL that ends in
// a slash names the page's index.
function placeOf(script) {
  const url = script.url || script.key;
  if (url.startsWith("data:")) {
    return { domain: "data:", dirs: [], name: url.slice(0, 60) };
  }
  let parsed;
  try {
    parsed = new URL(url.startsWith("blob:") ? url.slice(5) : url);
  } catch {
    return { domain: "(other)", dirs: [], name: url };
  }
  const segments = parsed.pathname.split("/").slice(1);
  const file = segments.pop() || "(index)";
  return {
    domain: parsed.host || parsed.protocol,
    dirs: segments.filter(Boolean),
    name: file + parsed.search,
  };
}

// The query fields of a script, for parseQuery.
const SCRIPT_QUERY_FIELDS = { url: true, domain: true, path: true, script: true };

/**
 * The text a query field reads in a script: its URL for a plain word.
 */
function scriptQueryText(script, field) {
  const { domain, dirs, name } = placeOf(script);
  switch (field) {
    case "domain":
      return domain;
    case "path":
      return `/${dirs.join("/")}`;
    case "script":
      return name;
    default:
      return script.url || script.key;
  }
}

function newNode(id, label, type) {
  return { id, label, type, children: new Map(), scripts: [] };
}

// A script's text is part of its key, so one URL can be several scripts.
// The second and later get the start of their hash in their label.
function addScript(node, script, name) {
  const taken = [...node.children.values()].some(
    child => child.type === "script" && child.name === name
  );
  const hash = script.key.split("#h=")[1] || "";
  const label = taken ? `${name} #${hash.slice(0, 8)}` : name;
  node.children.set(`s:${script.key}`, {
    id: `${node.id}/s:${script.key}`,
    label,
    name,
    type: "script",
    script,
    scripts: [script],
  });
}

// Joins a directory that holds only one directory with it, as "a/b".
function compact(node) {
  for (const [key, child] of node.children) {
    if (child.type !== "dir") {
      continue;
    }
    while (child.children.size === 1) {
      const only = [...child.children.values()][0];
      if (only.type !== "dir") {
        break;
      }
      child.label = `${child.label}/${only.label}`;
      child.children = only.children;
    }
    compact(child);
    node.children.set(key, child);
  }
}

/**
 * Groups scripts by domain, then directory. The page's domain comes first,
 * then the others by name. Within a node, directories come before scripts.
 */
function buildTree(scripts, pageUrl) {
  const root = newNode("", "", "root");
  for (const script of scripts) {
    const { domain, dirs, name } = placeOf(script);
    let node = root;
    node.scripts.push(script);
    const path = [`d:${domain}`, ...dirs.map(dir => `p:${dir}`)];
    path.forEach((key, index) => {
      if (!node.children.has(key)) {
        const label = index ? dirs[index - 1] : domain;
        node.children.set(
          key,
          newNode(`${node.id}/${key}`, label, index ? "dir" : "domain")
        );
      }
      node = node.children.get(key);
      node.scripts.push(script);
    });
    addScript(node, script, name);
  }
  for (const domain of root.children.values()) {
    compact(domain);
  }
  let pageHost = "";
  try {
    pageHost = new URL(pageUrl).host;
  } catch {}
  return [...root.children.values()].sort(
    (a, b) =>
      (b.label === pageHost) - (a.label === pageHost) ||
      a.label.localeCompare(b.label)
  );
}

function sortedChildren(node) {
  return [...node.children.values()].sort(
    (a, b) =>
      (a.type === "script") - (b.type === "script") ||
      a.label.localeCompare(b.label)
  );
}

// The rows of the nodes that are shown: every node whose parents are all
// open. A node is open unless the user closed it.
function visibleRows(nodes, closed, depth = 0, rows = []) {
  for (const node of nodes) {
    rows.push({ node, depth });
    if (node.type !== "script" && !closed.has(node.id)) {
      visibleRows(sortedChildren(node), closed, depth + 1, rows);
    }
  }
  return rows;
}

function totals(scripts) {
  const sum = {};
  for (const [key] of METRICS) {
    sum[key] = { hit: 0, total: 0 };
    for (const script of scripts) {
      sum[key].hit += script[key]?.hit || 0;
      sum[key].total += script[key]?.total || 0;
    }
  }
  return sum;
}

function renderBar(ratio) {
  return dom.div(
    { className: "fx-bar", title: counts(ratio) },
    dom.span(
      { className: "fx-bar-track" },
      dom.span({
        className: "fx-bar-fill",
        style: {
          width: ratio?.total ? `${(ratio.hit / ratio.total) * 100}%` : "0",
        },
      })
    ),
    percent(ratio)
  );
}

function renderTiles(scripts) {
  const sum = totals(scripts);
  return dom.div(
    { key: "tiles", className: "fx-tiles" },
    METRICS.map(([key, label]) =>
      dom.div(
        { key, className: "fx-tile" },
        dom.span({ className: "fx-dim" }, label),
        dom.span({ className: "fx-tile-value" }, percent(sum[key])),
        dom.span({ className: "fx-dim fx-mono" }, counts(sum[key]))
      )
    )
  );
}

function nodeMetrics(node) {
  return node.type === "script" ? node.script : totals(node.scripts);
}

function renderTreeLabel(node, depth, isOpen) {
  const twisty =
    node.type === "script"
      ? dom.span({ className: "fx-twisty" })
      : dom.span({ className: `fx-twisty${isOpen ? " fx-open" : ""}` }, "\u25B6");
  return dom.td(
    {
      className: `fx-record fx-tree-${node.type}`,
      title: node.type === "script" ? node.script.url || node.script.key : node.label,
      style: { paddingInlineStart: `${4 + depth * 14}px` },
    },
    twisty,
    node.label,
    node.type === "script"
      ? null
      : dom.span({ className: "fx-dim fx-tree-count" }, node.scripts.length)
  );
}

/**
 * The scripts as a tree table. A domain or directory row toggles its
 * children, a script row selects the script.
 */
function renderTree(nodes, { closed, selectedKey, onSelect, onToggle }) {
  const rows = visibleRows(nodes, closed);
  const activate = node =>
    node.type === "script" ? onSelect(node.script.key) : onToggle(node.id);
  return dom.table(
    { className: "fx-table fx-coverage-table" },
    dom.thead(
      null,
      dom.tr(
        null,
        dom.th({ scope: "col" }, "Script"),
        METRICS.map(([key, label]) => dom.th({ key, scope: "col" }, label))
      )
    ),
    dom.tbody(
      null,
      rows.map(({ node, depth }) => {
        const metrics = nodeMetrics(node);
        return dom.tr(
          {
            key: node.id,
            className:
              node.type === "script" && node.script.key === selectedKey
                ? "fx-selected"
                : "",
            tabIndex: 0,
            "aria-expanded":
              node.type === "script" ? undefined : !closed.has(node.id),
            onClick: () => activate(node),
            onKeyDown: event => {
              if (event.key === "Enter") {
                activate(node);
              }
            },
          },
          renderTreeLabel(node, depth, !closed.has(node.id)),
          METRICS.map(([key]) => dom.td({ key }, renderBar(metrics[key])))
        );
      })
    )
  );
}

// A function that has not run is [name, line, column] in the report, which
// lists the first of them.
function renderUncovered(script, openInDebugger) {
  if (!script) {
    return dom.div(
      { className: "fx-details fx-dim fx-details-empty" },
      "Select a script to see the functions that have not run."
    );
  }
  const missing = script.functions.total - script.functions.hit;
  return dom.div(
    { className: "fx-details" },
    dom.div({ className: "fx-title" }, shortUrl(script.url || script.key)),
    dom.div(
      { className: "fx-dim fx-details-empty" },
      `${missing} of ${script.functions.total} functions have not run.`
    ),
    script.uncovFn.map(([name, line, column], index) =>
      dom.div(
        { key: index, className: "fx-uncovered" },
        dom.span(null, name || "(anonymous)"),
        dom.button(
          {
            className: "fx-link",
            onClick: () => openInDebugger(script.url, line, column),
          },
          `:${line}:${column}`
        )
      )
    ),
    missing > script.uncovFn.length
      ? dom.div(
          { className: "fx-dim fx-details-empty" },
          `${missing - script.uncovFn.length} more`
        )
      : null
  );
}

module.exports = {
  SCRIPT_QUERY_FIELDS,
  scriptQueryText,
  buildTree,
  renderTiles,
  renderTree,
  renderUncovered,
};
