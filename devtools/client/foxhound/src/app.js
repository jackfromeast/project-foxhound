/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
"use strict";

const React = require("resource://devtools/client/shared/vendor/react.mjs");
const ReactDOM = require("resource://devtools/client/shared/vendor/react-dom.mjs");
const dom = require("resource://devtools/client/shared/vendor/react-dom-factories.js");
const SplitBox = React.createFactory(
  require("resource://devtools/client/shared/components/splitter/SplitBox.js")
);
const {
  KINDS,
  toRow,
  filterRows,
  parseQuery,
  matchesQuery,
} = require("resource://devtools/client/foxhound/src/records.js");

const {
  CoverageMerger,
} = require("resource://devtools/client/foxhound/src/coverage-merger.js");
const VirtualRows = React.createFactory(
  require("resource://devtools/client/foxhound/src/virtual-rows.js").VirtualRows
);
const {
  SCRIPT_QUERY_FIELDS,
  scriptQueryText,
  buildTree,
  renderTiles,
  renderTree,
  renderUncovered,
} = require("resource://devtools/client/foxhound/src/coverage-view.js");

const MAX_ROWS = 20000;
// Whole reports are rows only, as the merge counts what the collector derives
// from them. A dump record tells what a flush of the collector cost.
const UNMERGED_KINDS = new Set(["input_report", "taint_report", "dump"]);

const KIND_LABELS = {
  All: "All",
  Input: "Inputs",
  Compare: "Compares",
  Route: "Routes",
  Reflection: "Reflections",
  Sink: "Sinks",
  Sanitizer: "Sanitizers",
  Handler: "Handlers",
};

const COLUMNS = {
  records: ["Time", "Kind", "Record", "Detail", "Data", "Site"],
  flows: ["Time", "Sink", "Sources", "Value", "Site"],
};

const QUERY_HELP = {
  records:
    "Words, or field:word with the fields kind, record (also source), detail, data, value and site. A - in front of a term excludes it.",
  flows:
    "Words, or field:word with the fields sink, sources, value and site. A - in front of a term excludes it.",
  coverage:
    "Words, or field:word with the fields url, domain, path and script. A - in front of a term excludes it.",
};

// The query box takes words and field:word, with "-" to exclude.
const FILTER_HINTS = {
  records: "Query, e.g. source:document.cookie kind:input site:-gtm.js",
  flows: "Query, e.g. sink:innerHTML sources:location value:-null",
  coverage: "Query, e.g. domain:example.com script:main -vendor",
};

const EMPTY_HINTS = {
  records: "No records yet. Reload the page or use it to see what Foxhound records.",
  flows: "No taint flows yet. A flow shows when input data reaches a sink.",
};

function seconds(row, navStart) {
  return `${(Math.max(0, row.time - navStart) / 1000).toFixed(3)} s`;
}

function parseRecords({ file, lines }) {
  const records = [];
  for (const line of lines || []) {
    try {
      records.push(JSON.parse(line));
    } catch (e) {
      console.error(`Foxhound: bad record line in ${file}`, e);
    }
  }
  return records;
}

class App extends React.Component {
  constructor(props) {
    super(props);
    this.state = {
      rows: [],
      nextId: 1,
      navStart: Date.now(),
      pageUrl: "",
      kind: "All",
      text: "",
      inputOnly: false,
      keepOnNavigation: false,
      recording: false,
      selectedId: null,
      view: "records",
      report: null,
      selectedScript: null,
      closedNodes: new Set(),
      columnFilters: { records: {}, flows: {} },
    };
    this.handlers = null;
    this.merger = new CoverageMerger(report => this.onReport(report));
    this.renderRow = this.renderRow.bind(this);
  }

  onNavigate(time, url) {
    this.setState(state => ({
      navStart: time || Date.now(),
      pageUrl: url || "",
      rows: state.keepOnNavigation ? state.rows : [],
      selectedId: state.keepOnNavigation ? state.selectedId : null,
    }));
    if (!this.state.keepOnNavigation) {
      this.clearCoverage();
    }
  }

  componentWillUnmount() {
    this.merger.destroy();
  }

  clearCoverage() {
    this.merger.clear();
    this.setState({ report: null, selectedScript: null });
  }

  /**
   * Takes what the collector would write to its coverage directory: each
   * output is the record lines of a file, or a source text. Returns the
   * records of the lines.
   */
  addCollectorOutputs(outputs) {
    const blobs = outputs.filter(({ blob }) => blob).map(({ blob }) => blob);
    const records = outputs.flatMap(parseRecords);
    this.merger.add(
      records.filter(record => !UNMERGED_KINDS.has(record.kind)),
      blobs
    );
    this.addRows(records);
    return records;
  }

  // The records the Records view lists become rows. The others only count
  // in the merged report.
  addRows(records) {
    this.setState(state => {
      let { nextId } = state;
      const added = [];
      for (const record of records) {
        const row = toRow(record, nextId);
        if (row) {
          added.push(row);
          nextId++;
        }
      }
      if (!added.length) {
        return null;
      }
      const rows = state.rows.concat(added);
      return {
        rows: rows.length > MAX_ROWS ? rows.slice(-MAX_ROWS) : rows,
        nextId,
      };
    });
  }

  // The report comes from the merge code of the crawler's reports.
  onReport(report) {
    this.setState({ report });
    this.handlers?.reportMerged(report);
  }

  connect(handlers) {
    this.handlers = handlers;
    this.merger.everyUpdate = handlers.exportsReport;
    this.updateReportNeed();
  }

  // Only the Coverage view and the export read the report.
  updateReportNeed() {
    this.merger.setNeeded(
      this.state.view === "coverage" || Boolean(this.handlers?.exportsReport)
    );
  }

  showView(view) {
    this.handlers?.viewChanged(view);
    this.setState({ view }, () => this.updateReportNeed());
  }

  renderViewSwitch() {
    const { view } = this.state;
    return dom.div(
      { className: "fx-views" },
      [
        ["records", "Records"],
        ["flows", "Flows"],
        ["coverage", "Coverage"],
      ].map(([id, label]) =>
        dom.button(
          {
            key: id,
            className: "fx-view",
            "aria-pressed": view === id,
            onClick: () => this.showView(id),
          },
          label
        )
      )
    );
  }

  renderCoverage() {
    const scripts = this.state.report?.scripts || [];
    const terms = parseQuery(this.state.text, SCRIPT_QUERY_FIELDS);
    const shown = scripts.filter(script =>
      matchesQuery(terms, field => scriptQueryText(script, field))
    );
    const selected = scripts.find(
      script => script.key === this.state.selectedScript
    );
    return [
      renderTiles(shown),
      dom.div(
        { key: "body", className: "fx-body" },
        SplitBox({
          className: "fx-split",
          initialWidth: "34%",
          minSize: "160px",
          maxSize: "80%",
          splitterSize: 5,
          vert: true,
          endPanelControl: true,
          startPanel: dom.div(
            { className: "fx-list" },
            shown.length
              ? renderTree(buildTree(shown, this.state.pageUrl), {
                  closed: this.state.closedNodes,
                  selectedKey: this.state.selectedScript,
                  onSelect: key => this.setState({ selectedScript: key }),
                  onToggle: id => this.toggleNode(id),
                })
              : dom.div(
                  { className: "fx-empty" },
                  !scripts.length && this.merger.pending
                    ? "Preparing the coverage report."
                    : "No coverage yet. Counting starts now, so reload the page to see what its load runs."
                )
          ),
          endPanel: renderUncovered(selected, (url, line, column) =>
            this.handlers?.openInDebugger(url, line, column)
          ),
        })
      ),
      dom.div(
        { key: "status", className: "fx-status" },
        dom.span(null, `${shown.length} of ${scripts.length} scripts`),
        dom.span({ className: "fx-status-url" }, this.state.pageUrl)
      ),
    ];
  }

  toggleNode(id) {
    this.setState(state => {
      const closedNodes = new Set(state.closedNodes);
      if (!closedNodes.delete(id)) {
        closedNodes.add(id);
      }
      return { closedNodes };
    });
  }

  renderSite(site) {
    if (!site) {
      return null;
    }
    return dom.button(
      {
        className: "fx-link",
        title: `${site.url}:${site.line}:${site.column}`,
        onClick: event => {
          event.stopPropagation();
          this.handlers?.openInDebugger(site.url, site.line, site.column);
        },
      },
      site.label
    );
  }

  renderToolbar() {
    const { recording, text, inputOnly, keepOnNavigation, view } = this.state;
    return dom.div(
      { className: "fx-toolbar" },
      dom.button(
        {
          className: "fx-button fx-record",
          "aria-pressed": recording,
          title: recording ? "Stop recording" : "Start recording",
          onClick: () => this.handlers?.setRecording(!recording),
        },
        dom.span({ className: recording ? "fx-dot fx-dot-on" : "fx-dot" }),
        recording ? "Recording" : "Paused"
      ),
      dom.button(
        {
          className: "fx-button",
          onClick: () => {
            this.handlers?.forgetSeenSites();
            this.clearCoverage();
            this.setState({ rows: [], selectedId: null });
          },
        },
        "Clear"
      ),
      dom.input({
        className: "fx-filter",
        type: "search",
        placeholder: FILTER_HINTS[view],
        title: QUERY_HELP[view],
        "aria-label": "Query",
        value: text,
        onChange: event => this.setState({ text: event.target.value }),
      }),
      view === "records"
        ? dom.label(
            { className: "fx-check" },
            dom.input({
              type: "checkbox",
              checked: inputOnly,
              onChange: () => this.setState({ inputOnly: !inputOnly }),
            }),
            "Input data only"
          )
        : null,
      dom.label(
        { className: "fx-check" },
        dom.input({
          type: "checkbox",
          checked: keepOnNavigation,
          onChange: () =>
            this.setState({ keepOnNavigation: !keepOnNavigation }),
        }),
        "Keep on navigation"
      ),
      this.renderViewSwitch()
    );
  }

  renderPills() {
    const { kind } = this.state;
    const rows = this.state.rows.filter(row => row.view === "records");
    const counts = { All: rows.length };
    for (const row of rows) {
      counts[row.kind] = (counts[row.kind] || 0) + 1;
    }
    return dom.div(
      { className: "fx-pills" },
      ["All", ...KINDS].map(name =>
        dom.button(
          {
            key: name,
            className: "fx-pill",
            "aria-pressed": kind === name,
            onClick: () => this.setState({ kind: name }),
          },
          KIND_LABELS[name],
          dom.span({ className: "fx-count" }, counts[name] || 0)
        )
      )
    );
  }

  setColumnFilter(column, filter) {
    this.setState(state => {
      const { view } = state;
      return {
        columnFilters: {
          ...state.columnFilters,
          [view]: { ...state.columnFilters[view], [column]: filter },
        },
      };
    });
  }

  // Under each name is the column's filter: words a cell must hold, and
  // words after "-" it must not.
  renderTableHead(columns) {
    const filters = this.state.columnFilters[this.state.view];
    return dom.thead(
      null,
      dom.tr(
        null,
        columns.map(name => dom.th({ key: name, scope: "col" }, name))
      ),
      dom.tr(
        { className: "fx-column-filters" },
        columns.map(name =>
          dom.th(
            { key: name },
            name === "Time"
              ? null
              : dom.input({
                  className: "fx-column-filter",
                  type: "search",
                  placeholder: "filter",
                  title: "Rows whose cell holds every word. A word after - hides rows that hold it.",
                  "aria-label": `Filter ${name}`,
                  value: filters[name] || "",
                  onChange: event =>
                    this.setColumnFilter(name, event.target.value),
                })
          )
        )
      )
    );
  }

  renderTable(shown) {
    const { recording, view } = this.state;
    const columns = COLUMNS[view];
    if (!shown.length) {
      const filtered =
        this.state.text.trim() ||
        Object.values(this.state.columnFilters[view]).some(filter =>
          filter.trim()
        );
      if (!filtered) {
        return dom.div(
          { className: "fx-empty" },
          recording ? EMPTY_HINTS[view] : "Recording is paused."
        );
      }
    }
    // The table stays the same element while a filter empties it, so the
    // filter being typed keeps its focus.
    return dom.table(
      { className: `fx-table fx-table-${view}` },
      this.renderTableHead(columns),
      shown.length
        ? VirtualRows({
            rows: shown,
            renderRow: this.renderRow,
            scrollerSelector: ".fx-list",
          })
        : dom.tbody(
            null,
            dom.tr(
              null,
              dom.td(
                { className: "fx-empty", colSpan: columns.length },
                "No rows match the query or the column filters."
              )
            )
          )
    );
  }

  renderRow(row) {
    const { selectedId, navStart, view } = this.state;
    const select = () => this.setState({ selectedId: row.id });
    return dom.tr(
      {
        key: row.id,
        className: row.id === selectedId ? "fx-row fx-selected" : "fx-row",
        tabIndex: 0,
        onClick: select,
        onKeyDown: event => {
          if (event.key === "Enter") {
            select();
          }
        },
      },
      COLUMNS[view].map(name => this.renderCell(name, row, navStart))
    );
  }

  renderCell(name, row, navStart) {
    switch (name) {
      case "Time":
        return dom.td({ key: name, className: "fx-dim" }, seconds(row, navStart));
      case "Kind":
        return dom.td(
          { key: name, className: `fx-kind fx-kind-${row.kind}` },
          dom.span({ className: "fx-kind-mark" }),
          row.kind
        );
      case "Record":
      case "Sink":
        return dom.td({ key: name, className: "fx-record", title: row.api }, row.api);
      // An input read always carries input data, so its Data cell would
      // only repeat its kind.
      case "Data":
        return dom.td(
          { key: name, className: row.data === "Input" ? "fx-input" : "fx-dim" },
          row.kind === "Input" ? "" : row.data
        );
      case "Value":
        return dom.td({ key: name, className: "fx-input", title: row.value }, row.value);
      case "Site":
        return dom.td({ key: name }, this.renderSite(row.site));
      default:
        return dom.td({ key: name, title: row.detail }, row.detail);
    }
  }

  renderFlow(flow, index) {
    return dom.div(
      { key: index, className: "fx-flow" },
      dom.div({ className: "fx-heading" }, `Taint flow. ${flow.label}`),
      flow.steps.map((step, stepIndex) =>
        dom.div(
          { key: stepIndex, className: "fx-step" },
          dom.span(
            { className: `fx-role fx-role-${step.role}` },
            step.role
          ),
          dom.div(
            { className: "fx-step-body" },
            dom.div(null, step.operation),
            step.arguments.length
              ? dom.div(
                  { className: "fx-dim" },
                  step.arguments.map(arg => JSON.stringify(arg)).join(", ")
                )
              : null,
            this.renderSite(step.site)
          )
        )
      ),
      flow.hidden > 0
        ? dom.div({ className: "fx-dim" }, `${flow.hidden} more steps`)
        : null
    );
  }

  renderDetails(row) {
    if (!row) {
      return dom.div(
        { className: "fx-details fx-dim fx-details-empty" },
        this.state.view === "flows"
          ? "Select a flow to see its steps."
          : "Select a record to see its details."
      );
    }
    return dom.div(
      { className: "fx-details" },
      dom.div({ className: "fx-title" }, row.api),
      dom.div(
        { className: "fx-fields" },
        row.fields.map((entry, index) => [
          dom.span({ key: `l${index}`, className: "fx-dim" }, entry.label),
          dom.span({ key: `v${index}`, className: "fx-value" }, entry.value),
        ]),
        row.site
          ? [
              dom.span({ key: "sl", className: "fx-dim" }, "Site"),
              dom.span({ key: "sv" }, this.renderSite(row.site)),
            ]
          : null
      ),
      row.flows.map((flow, index) => this.renderFlow(flow, index))
    );
  }

  render() {
    if (this.state.view === "coverage") {
      return dom.div(
        { className: "fx-root" },
        this.renderToolbar(),
        this.renderCoverage()
      );
    }
    const { rows, view, kind, text, inputOnly, selectedId, pageUrl } =
      this.state;
    const isRecords = view === "records";
    const shown = filterRows(rows, {
      view,
      kind: isRecords ? kind : "All",
      text,
      inputOnly: isRecords && inputOnly,
      columns: this.state.columnFilters[view],
    });
    const listed = rows.filter(row => row.view === view);
    const selected = listed.find(row => row.id === selectedId);
    return dom.div(
      { className: "fx-root" },
      this.renderToolbar(),
      isRecords ? this.renderPills() : null,
      dom.div(
        { className: "fx-body" },
        SplitBox({
          className: "fx-split",
          initialWidth: "34%",
          minSize: "160px",
          maxSize: "80%",
          splitterSize: 5,
          vert: true,
          endPanelControl: true,
          startPanel: dom.div(
            { className: "fx-list" },
            this.renderTable(shown)
          ),
          endPanel: this.renderDetails(selected),
        })
      ),
      dom.div(
        { className: "fx-status" },
        dom.span(
          null,
          `${shown.length} of ${listed.length} ${isRecords ? "records" : "flows"}`
        ),
        dom.span({ className: "fx-status-url" }, pageUrl)
      )
    );
  }
}

function mountApp(container) {
  const ref = React.createRef();
  ReactDOM.render(React.createElement(App, { ref }), container);
  return {
    connect(handlers) {
      ref.current.connect(handlers);
    },
    setRecording(recording) {
      ref.current.setState({ recording });
    },
    onNavigate(time, url) {
      ref.current.onNavigate(time, url);
    },
    addCollectorOutputs(outputs) {
      return ref.current.addCollectorOutputs(outputs);
    },
    showView(view) {
      ref.current.showView(view);
    },
    setPageUrl(pageUrl) {
      ref.current.setState({ pageUrl });
    },
  };
}

module.exports = { mountApp };
