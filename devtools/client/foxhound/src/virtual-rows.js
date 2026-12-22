/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
"use strict";

const React = require("resource://devtools/client/shared/vendor/react.mjs");
const dom = require("resource://devtools/client/shared/vendor/react-dom-factories.js");

// The height foxhound.css gives .fx-row.
const ROW_HEIGHT = 22;
const OVERSCAN_ROWS = 20;

/**
 * A table body that renders only the rows in or near the visible part of the
 * element that scrolls it. `rows` are the items, `renderRow` makes the <tr>
 * of one, and `scrollerSelector` finds the scrolling ancestor.
 */
class VirtualRows extends React.Component {
  constructor(props) {
    super(props);
    this.state = { firstVisible: 0, visibleCount: 0 };
    this.bodyRef = React.createRef();
    this.update = this.update.bind(this);
  }

  componentDidMount() {
    this.scroller = this.bodyRef.current.closest(this.props.scrollerSelector);
    this.scroller.addEventListener("scroll", this.update);
    this.resizeObserver = new window.ResizeObserver(this.update);
    this.resizeObserver.observe(this.scroller);
    this.update();
  }

  componentWillUnmount() {
    this.scroller.removeEventListener("scroll", this.update);
    this.resizeObserver.disconnect();
  }

  update() {
    const { scrollTop, clientHeight } = this.scroller;
    const firstVisible = Math.floor(scrollTop / ROW_HEIGHT);
    const visibleCount = Math.ceil(clientHeight / ROW_HEIGHT) + 1;
    if (
      firstVisible !== this.state.firstVisible ||
      visibleCount !== this.state.visibleCount
    ) {
      this.setState({ firstVisible, visibleCount });
    }
  }

  renderSpacer(key, rowCount) {
    return rowCount
      ? dom.tr({ key, style: { height: `${rowCount * ROW_HEIGHT}px` } })
      : null;
  }

  render() {
    const { rows, renderRow } = this.props;
    const { firstVisible, visibleCount } = this.state;
    // Fewer rows can be left than the list was scrolled past.
    const lastStart = Math.max(0, rows.length - visibleCount);
    const start = Math.max(
      0,
      Math.min(firstVisible, lastStart) - OVERSCAN_ROWS
    );
    const end = Math.min(rows.length, start + visibleCount + 2 * OVERSCAN_ROWS);
    return dom.tbody(
      { ref: this.bodyRef },
      this.renderSpacer("above", start),
      rows.slice(start, end).map(renderRow),
      this.renderSpacer("below", rows.length - end)
    );
  }
}

module.exports = { VirtualRows };
