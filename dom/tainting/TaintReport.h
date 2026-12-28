/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_dom_TaintReport_h
#define mozilla_dom_TaintReport_h

#include "js/TypeDecls.h"
#include "js/friend/TaintInputReport.h"

namespace mozilla::dom {

// Dispatches __taintreport for a flow into a sink of the current global, and
// gives the detail of the event. It is all in C++, so that nothing that the
// page put in place of a method or getter is called. False when no event went
// out, maybe with an exception pending.
MOZ_CAN_RUN_SCRIPT_BOUNDARY bool SendTaintReport(
    JSContext* aCx, const JS::TaintReport& aReport,
    JS::MutableHandle<JS::Value> aDetail);

}  // namespace mozilla::dom

#endif  // mozilla_dom_TaintReport_h
