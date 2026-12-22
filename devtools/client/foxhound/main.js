/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
"use strict";

const { XPCOMUtils } = ChromeUtils.importESModule(
  "resource://gre/modules/XPCOMUtils.sys.mjs"
);
const { BrowserLoader } = ChromeUtils.importESModule(
  "resource://devtools/shared/loader/browser-loader.sys.mjs"
);

const require = BrowserLoader({
  baseURI: "resource://devtools/client/foxhound/",
  window,
}).require;

XPCOMUtils.defineConstant(this, "require", require);

const {
  mountApp,
} = require("resource://devtools/client/foxhound/src/app.js");

this.FoxhoundView = mountApp(document.querySelector("#content"));
