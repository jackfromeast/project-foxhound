/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "TaintReport.h"

#include "WorkerPrivate.h"
#include "WorkerScope.h"
#include "js/Array.h"
#include "js/PropertyAndElement.h"
#include "js/Stack.h"
#include "jsapi.h"
#include "mozilla/ErrorResult.h"
#include "mozilla/ScopeExit.h"
#include "mozilla/dom/BrowsingContext.h"
#include "mozilla/dom/CustomEvent.h"
#include "mozilla/dom/Document.h"
#include "mozilla/dom/DocumentInlines.h"
#include "mozilla/dom/InputReport.h"
#include "mozilla/dom/Location.h"
#include "mozilla/dom/RemoteWorkerTypes.h"
#include "mozilla/dom/ScriptSettings.h"
#include "mozilla/dom/ToJSValue.h"
#include "mozilla/dom/WorkerLocation.h"
#include "mozilla/dom/ipc/StructuredCloneData.h"
#include "nsContentUtils.h"
#include "nsGlobalWindowInner.h"
#include "nsITimer.h"
#include "nsJSUtils.h"
#include "nsPIDOMWindow.h"
#include "nsPIDOMWindowInlines.h"
#include "nsThreadUtils.h"
#include "xpcpublic.h"

namespace mozilla::dom {

namespace {

constexpr auto kEventName = u"__taintreport"_ns;

template <typename T>
bool Define(JSContext* aCx, JS::Handle<JSObject*> aObj, const char* aName,
            const T& aValue) {
  JS::Rooted<JS::Value> value(aCx);
  return ToJSValue(aCx, aValue, &value) &&
         JS_DefineProperty(aCx, aObj, aName, value, JSPROP_ENUMERATE);
}

bool DefineFlow(JSContext* aCx, JS::Handle<JSObject*> aObj,
                const JS::TaintReport& aReport,
                JS::Handle<JS::Value> aStackOfWorker = JS::UndefinedHandleValue) {
  JS::Rooted<JS::Value> stack(aCx, aStackOfWorker);
  if (aReport.stack) {
    stack.setObject(*aReport.stack);
  }
  JS::Rooted<JSString*> sink(aCx, JS_NewStringCopyZ(aCx, aReport.sink));
  return sink &&
         JS_DefineProperty(aCx, aObj, "str", aReport.str, JSPROP_ENUMERATE) &&
         JS_DefineProperty(aCx, aObj, "sink", sink, JSPROP_ENUMERATE) &&
         JS_DefineProperty(aCx, aObj, "stack", stack, JSPROP_ENUMERATE) &&
         (!aReport.isStackCut || Define(aCx, aObj, "stack_cut", true)) &&
         Define(aCx, aObj, "timestamp", aReport.timestamp);
}

// The window that script reaches through a window proxy, or null when it is of
// another process or of an origin that |aSubject| does not cover.
nsGlobalWindowInner* ReachableWindow(nsPIDOMWindowOuter* aOuter,
                                     nsIPrincipal* aSubject) {
  nsPIDOMWindowInner* inner =
      aOuter ? aOuter->GetCurrentInnerWindow() : nullptr;
  Document* doc = inner ? inner->GetExtantDoc() : nullptr;
  return doc && aSubject->SubsumesConsideringDomain(doc->NodePrincipal())
             ? nsGlobalWindowInner::Cast(inner)
             : nullptr;
}

bool GetHref(Location* aLocation, nsIPrincipal& aSubject, nsCString& aHref) {
  IgnoredErrorResult rv;
  aLocation->GetHref(aHref, aSubject, rv);
  return !rv.Failed();
}

bool IsTextDocument(Location* aLocation, nsIPrincipal& aSubject) {
  nsAutoCString protocol;
  IgnoredErrorResult rv;
  aLocation->GetProtocol(protocol, aSubject, rv);
  return protocol.EqualsLiteral("javascript:") ||
         protocol.EqualsLiteral("data:") || protocol.EqualsLiteral("about:");
}

// What the event of a document tells beside the flow.
struct Place {
  nsCString mLocation;
  nsCString mParentLocation;
  nsCString mReferrer;
  // The id of the document and the number of the report in it, while input
  // reports are on.
  Maybe<TaintReportIds> mIds;
};

// What the event of a window tells of the worker that the flow is in: its
// address, and the stack as text, since frames stay in their thread.
struct FlowOfWorker {
  JS::Handle<JS::Value> mAddress;
  JS::Handle<JS::Value> mStack;
  uint32_t mDropped;
  // The number of the report, or 0 when the worker can be in another process.
  double mSeq;
};

JSObject* NewDetail(JSContext* aCx, const JS::TaintReport& aReport,
                    const FlowOfWorker* aWorker, const Place& aPlace,
                    bool aSubframe) {
  JS::Rooted<JSObject*> detail(
      aCx, JS_NewObjectWithGivenProto(aCx, nullptr, nullptr));
  return detail && Define(aCx, detail, "subframe", aSubframe) &&
                 Define(aCx, detail, "loc", aPlace.mLocation) &&
                 Define(aCx, detail, "parentloc", aPlace.mParentLocation) &&
                 Define(aCx, detail, "referrer", aPlace.mReferrer) &&
                 DefineFlow(aCx, detail, aReport,
                            aWorker ? aWorker->mStack
                                    : JS::UndefinedHandleValue) &&
                 (!aPlace.mIds ||
                  (Define(aCx, detail, "doc", aPlace.mIds->mDoc) &&
                   Define(aCx, detail, "seq", aPlace.mIds->mSeq))) &&
                 (!aWorker ||
                  JS_DefineProperty(aCx, detail, "worker", aWorker->mAddress,
                                    JSPROP_ENUMERATE)) &&
                 (!aWorker || !aWorker->mDropped ||
                  JS_DefineProperty(aCx, detail, "dropped", aWorker->mDropped,
                                    JSPROP_ENUMERATE))
             ? detail.get()
             : nullptr;
}

bool Dispatch(JSContext* aCx, nsGlobalWindowInner* aTarget, Document* aDoc,
              JS::Handle<JS::Value> aDetail) {
  RefPtr<CustomEvent> event =
      NS_NewDOMCustomEvent(aDoc, aDoc->GetPresContext(), nullptr);
  event->InitCustomEvent(aCx, kEventName, true, false, aDetail);
  IgnoredErrorResult rv;
  aTarget->DispatchEvent(*event, CallerType::NonSystem, rv);
  return !rv.Failed();
}

bool SendFromWindow(JSContext* aCx, nsGlobalWindowInner* aWindow, bool aHasIds,
                    const JS::TaintReport& aReport, const FlowOfWorker* aWorker,
                    JS::MutableHandle<JS::Value> aDetail) {
  RefPtr<Document> doc = aWindow->GetExtantDoc();
  nsCOMPtr<nsPIDOMWindowOuter> outer = aWindow->GetOuterWindow();
  RefPtr<BrowsingContext> context =
      outer ? outer->GetBrowsingContext() : nullptr;
  RefPtr<Location> location = aWindow->Location();
  if (!doc || !context || !location) {
    return false;
  }
  nsCOMPtr<nsIPrincipal> subject = nsContentUtils::SubjectPrincipal(aCx);
  RefPtr<nsGlobalWindowInner> target = ReachableWindow(outer, subject);
  // As window.parent, the window itself when it has none.
  RefPtr<BrowsingContext> parentContext = context->GetParent();
  RefPtr<nsGlobalWindowInner> parent = ReachableWindow(
      parentContext ? parentContext->GetDOMWindow() : outer.get(), subject);

  Place place;
  if (!GetHref(location, *subject, place.mLocation)) {
    return false;
  }
  RefPtr<Location> parentLocation = parent ? parent->Location() : nullptr;
  if (!parentLocation ||
      !GetHref(parentLocation, *subject, place.mParentLocation)) {
    place.mParentLocation.AssignLiteral("different origin");
  }
  doc->GetReferrer(place.mReferrer);

  bool toParent = false;
  RefPtr<nsGlobalWindowInner> copyTarget;
  if (aHasIds) {
    place.mIds.emplace(
        NextTaintReportIds(aWindow, aWorker ? aWorker->mSeq : 0));
    copyTarget = ParentCopyTarget(doc);
  } else if (IsTextDocument(location, *subject)) {
    // Without ids such a document reports to its parent alone.
    toParent = parentContext;
    target = parent;
  }

  JSObject* detail = NewDetail(aCx, aReport, aWorker, place, toParent);
  if (!detail || !target) {
    return false;
  }
  aDetail.setObject(*detail);
  if (!Dispatch(aCx, target, doc, aDetail)) {
    return false;
  }
  if (copyTarget) {
    JSObject* copyDetail = NewDetail(aCx, aReport, aWorker, place, true);
    if (!copyDetail) {
      return false;
    }
    JS::Rooted<JS::Value> copy(aCx, JS::ObjectValue(*copyDetail));
    return Dispatch(aCx, copyTarget, doc, copy);
  }
  return true;
}

// The parts of a report on its way from a worker to a window, in this order.
enum PartOfReport : uint32_t {
  kText,
  kSink,
  kStack,
  kIsStackCut,
  kTime,
  kSeq,
  kAddress,
  kParts
};

bool HasWindow(const WorkerPrivate& aWorker) {
  return aWorker.IsDedicatedWorker() && aWorker.WindowID() != UINT64_MAX;
}

// Tells the window of a dedicated worker, or the windows of a shared one, which
// can be in other processes. A service worker has none, and neither has a worker
// inside of a shared one.
void SendToWindows(JSContext* aCx, WorkerPrivate* aWorker,
                   const JS::TaintReport& aReport, const nsString& aAddress) {
  if (!HasWindow(*aWorker) && !aWorker->IsSharedWorker()) {
    return;
  }
  WorkerTaintReports& reports = aWorker->TaintReports();
  if (!reports.WantsNext(aReport.sink)) {
    return;
  }
  auto drop = MakeScopeExit([&] { reports.Drop(); });

  JS::RootedValueArray<kParts> parts(aCx);
  parts[kText].setString(aReport.str);
  JS::Rooted<JSString*> stack(aCx);
  JSPrincipals* principals =
      JS::GetRealmPrincipals(JS::GetCurrentRealmOrNull(aCx));
  if (!ToJSValue(aCx, nsDependentCString(aReport.sink), parts[kSink]) ||
      !JS::BuildStackString(aCx, principals, aReport.stack, &stack) ||
      !ToJSValue(aCx, aAddress, parts[kAddress])) {
    JS_ClearPendingException(aCx);
    return;
  }
  parts[kStack].setString(stack);
  parts[kIsStackCut].setBoolean(aReport.isStackCut);
  parts[kTime].setNumber(aReport.timestamp);
  parts[kSeq].setNumber(HasWindow(*aWorker) ? double(NextTaintNumber()) : 0);
  JS::Rooted<JSObject*> list(aCx, JS::NewArrayObject(aCx, parts));
  if (!list) {
    JS_ClearPendingException(aCx);
    return;
  }

  // Nothing in it can be handed over. Data that could would be empty once it was
  // sent, and a shared worker has several windows.
  auto report = MakeRefPtr<ipc::StructuredCloneData>(
      JS::StructuredCloneScope::DifferentProcess,
      StructuredCloneHolder::TransferringNotSupported);
  JS::Rooted<JS::Value> value(aCx, JS::ObjectValue(*list));
  IgnoredErrorResult rv;
  report->Write(aCx, value, rv);
  if (rv.Failed()) {
    JS_ClearPendingException(aCx);
    return;
  }
  drop.release();
  reports.Add(*report, aReport.sink);
}

bool SendFromWorker(JSContext* aCx, const JS::TaintReport& aReport,
                    JS::MutableHandle<JS::Value> aDetail) {
  WorkerPrivate* worker = GetCurrentThreadWorkerPrivate();
  RefPtr<WorkerGlobalScope> scope = worker ? worker->GlobalScope() : nullptr;
  if (!scope || !IsWorkerGlobal(JS::CurrentGlobalOrNull(aCx))) {
    return false;
  }
  nsString href;
  RefPtr<WorkerLocation> location = scope->Location();
  location->GetHref(href);
  SendToWindows(aCx, worker, aReport, href);

  JS::Rooted<JSObject*> detail(
      aCx, JS_NewObjectWithGivenProto(aCx, nullptr, nullptr));
  if (!detail || !Define(aCx, detail, "loc", href) ||
      !DefineFlow(aCx, detail, aReport) ||
      !Define(aCx, detail, "worker", true)) {
    return false;
  }
  aDetail.setObject(*detail);
  RefPtr<CustomEvent> event = NS_NewDOMCustomEvent(scope, nullptr, nullptr);
  event->InitCustomEvent(aCx, kEventName, false, false, aDetail);
  IgnoredErrorResult rv;
  scope->DispatchEvent(*event, CallerType::NonSystem, rv);
  return !rv.Failed();
}

}  // namespace

bool SendTaintReport(JSContext* aCx, const JS::TaintReport& aReport,
                     JS::MutableHandle<JS::Value> aDetail) {
  if (!NS_IsMainThread()) {
    return SendFromWorker(aCx, aReport, aDetail);
  }
  JS::Rooted<JSObject*> global(aCx, JS::CurrentGlobalOrNull(aCx));
  RefPtr<nsGlobalWindowInner> window = xpc::WindowOrNull(global);
  const bool hasIds = window && InputReportsEnabled();
  if (!window) {
    window = xpc::SandboxWindowOrNull(global, aCx);
  }
  return window &&
         SendFromWindow(aCx, window, hasIds, aReport, nullptr, aDetail);
}

void SendTaintReportOfWorker(nsGlobalWindowInner* aWindow,
                             ipc::StructuredCloneData& aReport,
                             uint32_t aDropped) {
  AutoJSAPI jsapi;
  if (!aWindow || !aWindow->IsCurrentInnerWindow() || !jsapi.Init(aWindow)) {
    return;
  }
  JSContext* cx = jsapi.cx();
  JS::Rooted<JS::Value> list(cx);
  aReport.Read(cx, &list, IgnoreErrors());
  JS::RootedVector<JS::Value> parts(cx);
  if (!list.isObject() || !parts.resize(kParts)) {
    JS_ClearPendingException(cx);
    return;
  }
  JS::Rooted<JSObject*> object(cx, &list.toObject());
  for (uint32_t i = 0; i < kParts; i++) {
    if (!JS_GetElement(cx, object, i, parts[i])) {
      JS_ClearPendingException(cx);
      return;
    }
  }
  nsAutoCString sink;
  if (!parts[kText].isString() || !parts[kSink].isString() ||
      !parts[kTime].isNumber() || !parts[kSeq].isNumber() ||
      !AssignJSString(cx, sink, parts[kSink].toString())) {
    JS_ClearPendingException(cx);
    return;
  }

  JS::Rooted<JSString*> text(cx, parts[kText].toString());
  const FlowOfWorker worker{parts[kAddress], parts[kStack], aDropped,
                            parts[kSeq].toNumber()};
  JS::Rooted<JS::Value> detail(cx);
  JS::AutoTaintReportDispatch dispatching(cx);
  if (!SendFromWindow(cx, aWindow, InputReportsEnabled(),
                      {text, sink.get(), nullptr, parts[kTime].toNumber(),
                       parts[kIsStackCut].isTrue()},
                      &worker, &detail)) {
    JS_ClearPendingException(cx);
  }
}

// 20 us each in a window that listens, and up to 300 us with a long stack and a
// listener that reads all of it.
constexpr uint32_t kMaxReportsPerSecond = 500;
constexpr uint32_t kFirstReportsOfSink = 5;

WorkerTaintReports::WorkerTaintReports(WorkerPrivate& aWorker)
    : mWorker(aWorker) {}
WorkerTaintReports::~WorkerTaintReports() = default;

bool WorkerTaintReports::HasRoomFor(const char* aSink) const {
  return mSent < kMaxReportsPerSecond ||
         mSentOfSink.MaybeGet(nsDependentCString(aSink)).valueOr(0) <
             kFirstReportsOfSink;
}

bool WorkerTaintReports::WantsNext(const char* aSink) {
  const TimeStamp now = TimeStamp::Now();
  if (mStartOfSecond.IsNull() ||
      now - mStartOfSecond >= TimeDuration::FromSeconds(1)) {
    SendWaiting();
    mStartOfSecond = now;
    mSent = 0;
    mSentOfSink.Clear();
  }
  if (!mHasEnded && (HasRoomFor(aSink) || !mWaiting)) {
    return true;
  }
  Drop();
  return false;
}

void WorkerTaintReports::Add(ipc::StructuredCloneData& aReport,
                             const char* aSink) {
  if (HasRoomFor(aSink)) {
    mSent++;
    mSentOfSink.LookupOrInsert(nsDependentCString(aSink), 0)++;
    Send(aReport);
    return;
  }
  mWaiting = &aReport;
  mTimer = NS_NewTimerWithCallback(
               [this](nsITimer*) { SendWaiting(); }, 1000,
               nsITimer::TYPE_ONE_SHOT, "dom::WorkerTaintReports"_ns,
               mWorker.ControlEventTarget())
               .unwrapOr(nullptr);
}

void WorkerTaintReports::End() {
  mHasEnded = true;
  SendWaiting();
  if (mTimer) {
    mTimer->Cancel();
    mTimer = nullptr;
  }
}

void WorkerTaintReports::SendWaiting() {
  if (const RefPtr<ipc::StructuredCloneData> report = std::move(mWaiting)) {
    Send(*report);
  }
}

void WorkerTaintReports::Send(ipc::StructuredCloneData& aReport) {
  const uint32_t dropped = std::exchange(mDropped, 0);
  if (!HasWindow(mWorker)) {
    mWorker.TellWindowsOfSharedWorker(
        WorkerTaintReport(WrapNotNull(&aReport), dropped));
    return;
  }
  // It needs neither the Worker object nor the WorkerPrivate, so the window also
  // hears of a worker that it has terminated since.
  mWorker.TellWindow(NS_NewRunnableFunction(
      "dom::SendTaintReportOfWorker",
      [report = RefPtr(&aReport), windowId = mWorker.WindowID(), dropped] {
        RefPtr<nsGlobalWindowInner> window =
            nsGlobalWindowInner::GetInnerWindowWithId(windowId);
        SendTaintReportOfWorker(window, *report, dropped);
      }));
}

}  // namespace mozilla::dom
