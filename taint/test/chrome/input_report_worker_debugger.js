// A worker debugger script, which reads the data of its own messages, as
// Playwright's worker code does. These reads are not the page's.
"use strict";

this.onmessage = function (event) {
  postMessage("read " + event.data);
};
