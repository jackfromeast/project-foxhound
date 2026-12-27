/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
"use strict";

const KINDS = [
  "Input",
  "Compare",
  "Route",
  "Reflection",
  "Sink",
  "Sanitizer",
  "Handler",
];

// A comparison whose tested string came from the path is a route compare.
function isRouteCompare(record) {
  return (
    record.kind === "compare" &&
    typeof record.key === "string" &&
    !!record.key &&
    (record.taint_sources || []).some(
      source =>
        /(^|\.)pathname$/.test(source) ||
        source === "location.href" ||
        source === "document.URL"
    )
  );
}

function quote(value) {
  return value === null || value === undefined ? "" : JSON.stringify(value);
}

function shortFile(filename) {
  if (!filename) {
    return "";
  }
  const path = filename.split(/[?#]/)[0];
  return path.slice(path.lastIndexOf("/") + 1) || filename;
}

function toSite(location) {
  if (!location || !location.filename) {
    return null;
  }
  const line = location.line || location.scriptline || 0;
  const column = location.pos || 0;
  return {
    url: location.filename,
    line,
    column,
    function: location.function || "",
    label: `${shortFile(location.filename)}:${line}:${column}`,
  };
}

function field(label, value) {
  return { label, value: String(value) };
}

function flowSteps(range) {
  const steps = range.steps.map(step => ({
    role: step.source ? "Source" : "Step",
    operation: step.repeats ? `${step.operation} (repeats)` : step.operation,
    arguments: step.arguments,
    site: toSite(step.location),
  }));
  if (steps.length && steps[0].role === "Step") {
    steps[0].role = "Sink";
  }
  return steps.reverse();
}

function sourcesOf(ranges) {
  const names = new Set();
  for (const range of ranges) {
    for (const step of range.steps) {
      if (step.source) {
        names.add(step.operation);
      }
    }
  }
  return [...names];
}

function flowToRow(raw) {
  const sources = sourcesOf(raw.ranges);
  const sinkStep = raw.ranges[0]?.steps[0];
  const fields = [
    field("Kind", "Sink reached with input data"),
    field("Sources", sources.join(", ") || "unknown"),
    field("Value", quote(raw.value)),
    field("Length", `${raw.valueLength} characters`),
    field("Frame", raw.frameUrl),
  ];
  return {
    view: "flows",
    kind: "Sink",
    api: raw.sink,
    detail: sources.join(", ") || "unknown source",
    value: quote(raw.value),
    data: "Input",
    site: toSite(sinkStep?.location),
    fields,
    flows: raw.ranges.map(range => ({
      label: `Characters ${range.begin} to ${range.end}`,
      steps: flowSteps(range),
      hidden: range.stepsTotal - range.steps.length,
    })),
  };
}

function inputDetail(record) {
  const key = record.key === null ? "" : ` ${quote(record.key)}`;
  if (record.kind === "compare") {
    const flags = record.flags ? ` /${record.flags}` : "";
    return `with${key}${flags}, ${record.present ? "matched" : "no match"}`;
  }
  if (record.kind === "reflection") {
    return `${quote(record.key)} written back in ${record.where}`;
  }
  if (record.kind === "enumerate") {
    return `${record.operation} listed ${(record.names || []).length} names`;
  }
  return `${record.operation}${key}${record.present ? "" : ", not present"}`;
}

function inputToRow(raw) {
  const { record } = raw;
  let kind = "Input";
  if (isRouteCompare(record)) {
    kind = "Route";
  } else if (record.kind === "compare") {
    kind = "Compare";
  } else if (record.kind === "reflection") {
    kind = "Reflection";
  }
  const fields = [
    field("Kind", record.kind),
    field("Source", record.source),
    field("Operation", record.operation),
  ];
  if (record.key !== null && record.key !== undefined) {
    fields.push(field("Key", quote(record.key)));
  }
  if (record.names?.length) {
    fields.push(field("Names", record.names.join(", ")));
  }
  fields.push(field("Present", record.present ? "yes" : "no"));
  if (record.excerpt !== null && record.excerpt !== undefined) {
    fields.push(field("Value", quote(record.excerpt)));
  }
  if (record.taint_sources?.length) {
    fields.push(field("Taint sources", record.taint_sources.join(", ")));
  }
  if (record.channel) {
    fields.push(field("Channel", record.channel));
  }
  if (record.origin) {
    fields.push(field("Origin", record.origin));
  }
  if (record.input_url) {
    fields.push(field("Input URL", record.input_url));
  }
  if (record.site?.function) {
    fields.push(field("Function", record.site.function));
  }
  fields.push(field("Frame", raw.frameUrl));
  if (raw.workerUrl) {
    fields.push(field("Worker", raw.workerUrl));
  }
  // A value read back from a generic carrier such as an object names the
  // carrier as its source. Its taint names the input it came from.
  const origin = record.taint_sources?.length
    ? record.taint_sources.join(", ")
    : record.source;
  return {
    kind,
    api:
      record.kind === "compare" ? `${origin} ${record.operation}` : origin,
    detail: inputDetail(record),
    data: record.present || record.taint_sources?.length ? "Input" : "",
    site: toSite(record.site),
    fields,
    flows: [],
  };
}

const SANITIZER_PREFIX = "sanitizer:";

// A sink reached with tainted data also makes a taint report, whose flow the
// Flows view shows.
function sinkToRow(raw) {
  const isSanitizer = raw.sink.startsWith(SANITIZER_PREFIX);
  const site = toSite({ filename: raw.siteUrl, line: raw.line, pos: raw.col });
  const data = raw.tainted ? "Input" : "Constant";
  return {
    kind: isSanitizer ? "Sanitizer" : "Sink",
    api: isSanitizer ? raw.sink.slice(SANITIZER_PREFIX.length) : raw.sink,
    detail: raw.tainted ? "input data passed through" : "constant data",
    data,
    site,
    fields: [
      field(
        "Kind",
        isSanitizer
          ? "Sanitizer call"
          : `Sink reached with ${raw.tainted ? "input" : "constant"} data`
      ),
      field("Data", raw.tainted ? "carries input data" : "no input data"),
      field("Thread", raw.worker ? "worker" : "main"),
    ],
    flows: [],
  };
}

function handlerToRow(raw) {
  const triggered = raw.kind === "handler_trigger";
  const target = raw.target || raw.targetKind;
  const text = raw.targetText ? ` ${quote(raw.targetText)}` : "";
  const fields = [
    field("Kind", triggered ? "Listener triggered" : "Listener registered"),
    field("Event", raw.eventType),
    field("Target", target),
  ];
  if (raw.targetText) {
    fields.push(field("Target text", raw.targetText));
  }
  fields.push(
    field("Registered by", raw.regKind),
    field("Handler", raw.handlerName || "(anonymous)"),
    field(
      "Options",
      ["capture", "once", "passive"].filter(name => raw[name]).join(", ") ||
        "none"
    )
  );
  if (raw.regSite) {
    fields.push(field("Registered at", raw.regSite));
  }
  fields.push(field("Frame", raw.pageUrl));
  return {
    kind: "Handler",
    api: raw.eventType,
    detail: `${triggered ? "triggered" : "registered"} on ${target}${text}`,
    data: "",
    site: toSite({
      filename: raw.handlerUrl,
      line: raw.handlerLine,
      function: raw.handlerName,
    }),
    fields,
    flows: [],
  };
}

// The collector's record kinds the Records and Flows views list.
const CONVERTERS = {
  taint_report: flowToRow,
  input_report: inputToRow,
  sink_reach: sinkToRow,
  handler_register: handlerToRow,
  handler_trigger: handlerToRow,
};

/**
 * Turns a record of the collector into a row of the Records or the Flows
 * view, or null for a record no view lists.
 */
function toRow(raw, id) {
  const convert = CONVERTERS[raw.kind];
  const row = convert ? convert(raw) : null;
  if (!row) {
    return null;
  }
  row.id = id;
  row.view = row.view || "records";
  // A record the collector makes for the crawler too carries no time.
  row.time = raw.time ?? Date.now();
  row.search = [
    row.api,
    row.detail,
    row.value || "",
    row.site?.url || "",
    row.site?.label || "",
  ]
    .join(" ")
    .toLowerCase();
  return row;
}

// The text a column filter matches in a row.
function cellText(column, row) {
  switch (column) {
    case "Kind":
      return row.kind;
    case "Record":
    case "Sink":
      return row.api;
    case "Data":
      return row.kind === "Input" ? "" : row.data;
    case "Value":
      return row.value || "";
    case "Site":
      return row.site ? `${row.site.url} ${row.site.label}` : "";
    default:
      return row.detail;
  }
}

// The query field names and the column each one reads.
const QUERY_FIELDS = {
  kind: "Kind",
  record: "Record",
  source: "Record",
  sink: "Sink",
  detail: "Detail",
  sources: "Sources",
  data: "Data",
  value: "Value",
  site: "Site",
};

/**
 * Splits a query into terms. A term is a word, or field:word for a field in
 * `fields`, and a "-" in front of either negates it:
 * "source:document.cookie site:-gtm.js". A word with a colon that names no
 * field, such as "https://a.com", is a plain word.
 */
function parseQuery(query, fields = QUERY_FIELDS) {
  const terms = [];
  for (const raw of query.toLowerCase().split(/\s+/)) {
    let word = raw;
    let negate = false;
    if (word.startsWith("-")) {
      negate = true;
      word = word.slice(1);
    }
    let field = "";
    const colon = word.indexOf(":");
    if (colon > 0 && Object.hasOwn(fields, word.slice(0, colon))) {
      field = word.slice(0, colon);
      word = word.slice(colon + 1);
      if (word.startsWith("-")) {
        negate = !negate;
        word = word.slice(1);
      }
    }
    // A term still being typed, such as "-" or "site:", matches every row.
    if (word) {
      terms.push({ field, word, negate });
    }
  }
  return terms;
}

/**
 * Whether a row matches every term. `textOf(field)` gives the text a field
 * reads, and `textOf("")` the text a plain word reads.
 */
function matchesQuery(terms, textOf) {
  return terms.every(
    ({ field, word, negate }) =>
      textOf(field).toLowerCase().includes(word) !== negate
  );
}

function rowText(row, field) {
  return field ? cellText(QUERY_FIELDS[field], row) : row.search;
}

function filterRows(rows, { view, kind, text, inputOnly, columns = {} }) {
  const terms = parseQuery(text);
  // A column filter is a query whose words all read that column.
  const active = Object.entries(columns).map(([column, filter]) => [
    column,
    parseQuery(filter, {}),
  ]);
  return rows.filter(
    row =>
      row.view === view &&
      (kind === "All" || row.kind === kind) &&
      (!inputOnly || row.data === "Input") &&
      matchesQuery(terms, field => rowText(row, field)) &&
      active.every(([column, terms]) =>
        matchesQuery(terms, () => cellText(column, row))
      )
  );
}

module.exports = { KINDS, toRow, filterRows, parseQuery, matchesQuery };
