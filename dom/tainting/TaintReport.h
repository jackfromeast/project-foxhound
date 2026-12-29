/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_dom_TaintReport_h
#define mozilla_dom_TaintReport_h

#include "js/TypeDecls.h"
#include "js/friend/TaintInputReport.h"
#include "mozilla/RefPtr.h"
#include "mozilla/TimeStamp.h"
#include "nsCOMPtr.h"
#include "nsTHashMap.h"

class nsGlobalWindowInner;
class nsITimer;

namespace mozilla::dom {

class WorkerPrivate;

namespace ipc {
class StructuredCloneData;
}  // namespace ipc

// Dispatches __taintreport for a flow into a sink of the current global, and
// gives the detail of the event. It is all in C++, so that nothing that the
// page put in place of a method or getter is called. False when no event went
// out, maybe with an exception pending.
MOZ_CAN_RUN_SCRIPT_BOUNDARY bool SendTaintReport(
    JSContext* aCx, const JS::TaintReport& aReport,
    JS::MutableHandle<JS::Value> aDetail);

// A flow in a worker is told to the worker, and also to its window, or to each
// window that holds a shared worker. This dispatches the event of the window,
// for what the worker wrote. A window that was left hears nothing. |aDropped|
// flows since the event before this one have none.
MOZ_CAN_RUN_SCRIPT_BOUNDARY void SendTaintReportOfWorker(
    nsGlobalWindowInner* aWindow, ipc::StructuredCloneData& aReport,
    uint32_t aDropped);

// The reports of a worker on their way to its windows, in the thread of the
// worker. Each one costs the page time, so only so many leave in a second, and
// beside them the first ones of each sink, since a sink with many flows would hide
// the others. Of the flows behind them the first one waits for the next second, or
// for the end of the worker, and tells how many the others are.
class WorkerTaintReports final {
 public:
  explicit WorkerTaintReports(WorkerPrivate& aWorker);
  ~WorkerTaintReports();

  // Whether a flow has to be written for Add(). Counts it otherwise.
  bool WantsNext(const char* aSink);
  void Add(ipc::StructuredCloneData& aReport, const char* aSink);
  void Drop() { mDropped++; }
  // The worker does not run again.
  void End();

 private:
  bool HasRoomFor(const char* aSink) const;
  void Send(ipc::StructuredCloneData& aReport);
  void SendWaiting();

  WorkerPrivate& mWorker;
  TimeStamp mStartOfSecond;
  uint32_t mSent = 0;
  nsTHashMap<nsCString, uint32_t> mSentOfSink;
  uint32_t mDropped = 0;
  bool mHasEnded = false;
  RefPtr<ipc::StructuredCloneData> mWaiting;
  nsCOMPtr<nsITimer> mTimer;
};

}  // namespace mozilla::dom

#endif  // mozilla_dom_TaintReport_h
