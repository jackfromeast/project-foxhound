/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "TaintReport.h"

#include "WorkerPrivate.h"
#include "WorkerScope.h"
#include "js/PropertyAndElement.h"
#include "jsapi.h"
#include "mozilla/ErrorResult.h"
#include "mozilla/dom/BrowsingContext.h"
#include "mozilla/dom/CustomEvent.h"
#include "mozilla/dom/Document.h"
#include "mozilla/dom/DocumentInlines.h"
#include "mozilla/dom/InputReport.h"
#include "mozilla/dom/Location.h"
#include "mozilla/dom/ToJSValue.h"
#include "mozilla/dom/WorkerLocation.h"
#include "nsContentUtils.h"
#include "nsGlobalWindowInner.h"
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
                const JS::TaintReport& aReport) {
  JS::Rooted<JS::Value> stack(aCx);
  if (aReport.stack) {
    stack.setObject(*aReport.stack);
  }
  JS::Rooted<JSString*> sink(aCx, JS_NewStringCopyZ(aCx, aReport.sink));
  return sink &&
         JS_DefineProperty(aCx, aObj, "str", aReport.str, JSPROP_ENUMERATE) &&
         JS_DefineProperty(aCx, aObj, "sink", sink, JSPROP_ENUMERATE) &&
         JS_DefineProperty(aCx, aObj, "stack", stack, JSPROP_ENUMERATE) &&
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

JSObject* NewDetail(JSContext* aCx, const JS::TaintReport& aReport,
                    const Place& aPlace, bool aSubframe) {
  JS::Rooted<JSObject*> detail(
      aCx, JS_NewObjectWithGivenProto(aCx, nullptr, nullptr));
  return detail && Define(aCx, detail, "subframe", aSubframe) &&
                 Define(aCx, detail, "loc", aPlace.mLocation) &&
                 Define(aCx, detail, "parentloc", aPlace.mParentLocation) &&
                 Define(aCx, detail, "referrer", aPlace.mReferrer) &&
                 DefineFlow(aCx, detail, aReport) &&
                 (!aPlace.mIds ||
                  (Define(aCx, detail, "doc", aPlace.mIds->mDoc) &&
                   Define(aCx, detail, "seq", aPlace.mIds->mSeq)))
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
                    const JS::TaintReport& aReport,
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
    place.mIds.emplace(NextTaintReportIds(aWindow));
    copyTarget = ParentCopyTarget(doc);
  } else if (IsTextDocument(location, *subject)) {
    // Without ids such a document reports to its parent alone.
    toParent = parentContext;
    target = parent;
  }

  JSObject* detail = NewDetail(aCx, aReport, place, toParent);
  if (!detail || !target) {
    return false;
  }
  aDetail.setObject(*detail);
  if (!Dispatch(aCx, target, doc, aDetail)) {
    return false;
  }
  if (copyTarget) {
    JSObject* copyDetail = NewDetail(aCx, aReport, place, true);
    if (!copyDetail) {
      return false;
    }
    JS::Rooted<JS::Value> copy(aCx, JS::ObjectValue(*copyDetail));
    return Dispatch(aCx, copyTarget, doc, copy);
  }
  return true;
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
  return window && SendFromWindow(aCx, window, hasIds, aReport, aDetail);
}

}  // namespace mozilla::dom
