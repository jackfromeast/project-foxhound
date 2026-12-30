/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
/*
 * Modifications Copyright SAP SE. 2019-2021.  All rights reserved.
 */

#include "mozilla/dom/MessageEvent.h"

#include "jsapi.h"
#include "mozilla/HoldDropJSObjects.h"
#include "mozilla/dom/BrowsingContext.h"
#include "mozilla/dom/InputReport.h"
#include "mozilla/dom/MessageEventBinding.h"
#include "mozilla/dom/MessagePort.h"
#include "mozilla/dom/MessagePortBinding.h"
#include "mozilla/dom/ServiceWorker.h"

#include "nsJSUtils.h"
#include "nsTaintingUtils.h"

namespace mozilla::dom {

namespace {

// Foxhound: the object a message arrived on, as the name of its interface,
// such as Window, MessagePort, BroadcastChannel, Worker, WebSocket or
// EventSource.
const char* MessageChannelOf(EventTarget* aTarget) {
  if (!aTarget) {
    return "unknown";
  }
  if (aTarget->IsInnerWindow() || aTarget->IsOuterWindow()) {
    return "Window";
  }
  JSObject* wrapper = aTarget->GetWrapperPreserveColor();
  return wrapper ? JS::GetClass(wrapper)->name : "unknown";
}

// Foxhound: whether the message went between a page and a dedicated worker that
// it started. Nobody else can send there, so the data only keeps the taint that
// it has.
bool IsBetweenPageAndWorker(const MessageEvent& aEvent) {
  const char* channel = MessageChannelOf(aEvent.GetTarget());
  return aEvent.IsTrusted() &&
         (strcmp(channel, "Worker") == 0 ||
          strcmp(channel, "DedicatedWorkerGlobalScope") == 0);
}

// Foxhound: whether the data came through a WebSocket, which marked it with a
// source of its own.
bool HasSourceOfSocket(const MessageEvent& aEvent) {
  return aEvent.IsTrusted() &&
         strcmp(MessageChannelOf(aEvent.GetTarget()), "WebSocket") == 0 &&
         IsTaintSourceActive("WebSocket.MessageEvent.data");
}

const char* ValueTagOf(const JS::Value& aValue) {
  if (aValue.isObject()) {
    return "[object]";
  }
  if (aValue.isNumber()) {
    return "[number]";
  }
  if (aValue.isBoolean()) {
    return "[boolean]";
  }
  if (aValue.isBigInt()) {
    return "[bigint]";
  }
  if (aValue.isSymbol()) {
    return "[symbol]";
  }
  return nullptr;
}

// |aIsMarked| says whether the data was marked as a MessageEvent source, by the
// step with the number |aStep|.
void ReportDataRead(const MessageEvent& aEvent, JSContext* aCx,
                    JS::Handle<JS::Value> aData, bool aIsMarked,
                    uint32_t aStep) {
  nsTArray<nsCString> sources;
  bool present = !aData.isNullOrUndefined();
  nsAutoJSString data;
  if (aData.isString()) {
    if (!data.init(aCx, aData)) {
      JS_ClearPendingException(aCx);
      return;
    }
    CollectAttackerSources(data.Taint(), sources);
  } else if (present && aIsMarked) {
    sources.AppendElement("MessageEvent"_ns);
  }
  aEvent.ReportRead("data", present, aData.isString() ? &data : nullptr,
                    ValueTagOf(aData), sources, aData.isString() ? 0 : aStep);
}

}  // namespace

void MessageEvent::ReportRead(const char* aOperation, bool aPresent,
                              const nsAString* aValue, const char* aValueTag,
                              const nsTArray<nsCString>& aSources,
                              uint32_t aLastStep) const {
  InputRead read;
  read.mSource = "MessageEvent";
  read.mOperation = aOperation;
  read.mPresent = aPresent;
  read.mValue = aValue;
  read.mValueTag = aValueTag;
  read.mLastStep = aLastStep;
  read.mTaintSources = &aSources;
  read.mChannel = MessageChannelOf(GetTarget());
  read.mOrigin = &mOrigin;
  read.mTrusted = Some(IsTrusted());
  ReportInputRead(read);
}

NS_IMPL_CYCLE_COLLECTION_CLASS(MessageEvent)

NS_IMPL_CYCLE_COLLECTION_UNLINK_BEGIN_INHERITED(MessageEvent, Event)
  tmp->mData.setUndefined();
  NS_IMPL_CYCLE_COLLECTION_UNLINK(mWindowSource)
  NS_IMPL_CYCLE_COLLECTION_UNLINK(mPortSource)
  NS_IMPL_CYCLE_COLLECTION_UNLINK(mServiceWorkerSource)
  NS_IMPL_CYCLE_COLLECTION_UNLINK(mPorts)
NS_IMPL_CYCLE_COLLECTION_UNLINK_END

NS_IMPL_CYCLE_COLLECTION_TRAVERSE_BEGIN_INHERITED(MessageEvent, Event)
  NS_IMPL_CYCLE_COLLECTION_TRAVERSE(mWindowSource)
  NS_IMPL_CYCLE_COLLECTION_TRAVERSE(mPortSource)
  NS_IMPL_CYCLE_COLLECTION_TRAVERSE(mServiceWorkerSource)
  NS_IMPL_CYCLE_COLLECTION_TRAVERSE(mPorts)
NS_IMPL_CYCLE_COLLECTION_TRAVERSE_END

NS_IMPL_CYCLE_COLLECTION_TRACE_BEGIN_INHERITED(MessageEvent, Event)
  NS_IMPL_CYCLE_COLLECTION_TRACE_JS_MEMBER_CALLBACK(mData)
NS_IMPL_CYCLE_COLLECTION_TRACE_END

NS_INTERFACE_MAP_BEGIN_CYCLE_COLLECTION(MessageEvent)
NS_INTERFACE_MAP_END_INHERITING(Event)

NS_IMPL_ADDREF_INHERITED(MessageEvent, Event)
NS_IMPL_RELEASE_INHERITED(MessageEvent, Event)

MessageEvent::MessageEvent(EventTarget* aOwner, nsPresContext* aPresContext,
                           WidgetEvent* aEvent)
    : Event(aOwner, aPresContext, aEvent), mData(JS::UndefinedValue()) {}

MessageEvent::~MessageEvent() { DropJSObjects(this); }

JSObject* MessageEvent::WrapObjectInternal(JSContext* aCx,
                                           JS::Handle<JSObject*> aGivenProto) {
  return mozilla::dom::MessageEvent_Binding::Wrap(aCx, this, aGivenProto);
}

void MessageEvent::GetData(JSContext* aCx, JS::MutableHandle<JS::Value> aData,
                           ErrorResult& aRv) {
  // Foxhound: MessageEvent source on every string of the data, nested ones
  // included. It is marked once, on the event's own data, so that every reader
  // sees the same flows and a page reading event.data in a loop does not walk
  // the data each time. A read that is no source, by privileged script or
  // while the source is off, leaves the marking to the next read.
  if (!mDataTaintMarked && IsTaintSourceActive("MessageEvent") &&
      !IsBetweenPageAndWorker(*this)) {
    mDataTaintMarked = true;
    // A text comes back as a copy that has the mark.
    JS::Rooted<JS::Value> data(aCx, mData);
    if (!IsTrusted()) {
      // An event that a script made is still in its hands. Its bytes cannot get
      // a copy, and those of a message have its taint already.
      mDataStep =
          MarkTaintSourceWithoutBytes(aCx, &data, "MessageEvent", mOrigin);
    } else if (!HasSourceOfSocket(*this)) {
      mDataStep = MarkTaintSource(aCx, &data, "MessageEvent", mOrigin);
    }
    mData = data;
  }

  aData.set(mData);

  if (!JS_WrapValue(aCx, aData)) {
    aRv.Throw(NS_ERROR_FAILURE);
    return;
  }

  if (MOZ_UNLIKELY(InputReportsEnabled())) {
    ReportDataRead(*this, aCx, aData, mDataTaintMarked, mDataStep);
  }
}

void MessageEvent::GetOrigin(nsAString& aOrigin) const {
  aOrigin = mOrigin;
  // Foxhound: a compare-only source, so that the page's origin checks make
  // compare records while sinks ignore the origin. The taint is on this copy,
  // so every read gets a fresh string.
  if (!mOrigin.IsEmpty()) {
    MarkTaintSource(aOrigin, "MessageEvent.origin", mOrigin);
  }
  // Foxhound: the origin check that gates a handler.
  if (MOZ_UNLIKELY(InputReportsEnabled())) {
    nsTArray<nsCString> sources;
    ReportRead("origin", !mOrigin.IsEmpty(), &aOrigin, nullptr, sources);
  }
}

void MessageEvent::GetLastEventId(nsAString& aLastEventId) const {
  aLastEventId = mLastEventId;
  if (MOZ_UNLIKELY(InputReportsEnabled())) {
    nsTArray<nsCString> sources;
    ReportRead("lastEventId", !mLastEventId.IsEmpty(), &mLastEventId, nullptr,
               sources);
  }
}

void MessageEvent::GetSource(
    Nullable<OwningWindowProxyOrMessagePortOrServiceWorker>& aValue) const {
  if (mWindowSource) {
    aValue.SetValue().SetAsWindowProxy() = mWindowSource;
    if (MOZ_UNLIKELY(InputReportsEnabled())) {
      NoteMessageSender(mWindowSource);
    }
  } else if (mPortSource) {
    aValue.SetValue().SetAsMessagePort() = mPortSource;
  } else if (mServiceWorkerSource) {
    aValue.SetValue().SetAsServiceWorker() = mServiceWorkerSource;
  }
}

/* static */
already_AddRefed<MessageEvent> MessageEvent::Constructor(
    const GlobalObject& aGlobal, const nsAString& aType,
    const MessageEventInit& aParam) {
  nsCOMPtr<EventTarget> t = do_QueryInterface(aGlobal.GetAsSupports());
  return Constructor(t, aType, aParam);
}

/* static */
already_AddRefed<MessageEvent> MessageEvent::Constructor(
    EventTarget* aEventTarget, const nsAString& aType,
    const MessageEventInit& aParam) {
  RefPtr<MessageEvent> event = new MessageEvent(aEventTarget, nullptr, nullptr);

  event->InitEvent(aType, aParam.mBubbles, aParam.mCancelable);
  bool trusted = event->Init(aEventTarget);
  event->SetTrusted(trusted);

  event->mData = aParam.mData;

  mozilla::HoldJSObjects(event.get());

  event->mOrigin = aParam.mOrigin;
  event->mLastEventId = aParam.mLastEventId;

  if (!aParam.mSource.IsNull()) {
    if (aParam.mSource.Value().IsWindowProxy()) {
      event->mWindowSource = aParam.mSource.Value().GetAsWindowProxy().get();
    } else if (aParam.mSource.Value().IsMessagePort()) {
      event->mPortSource = aParam.mSource.Value().GetAsMessagePort();
    } else {
      event->mServiceWorkerSource = aParam.mSource.Value().GetAsServiceWorker();
    }

    MOZ_ASSERT(event->mWindowSource || event->mPortSource ||
               event->mServiceWorkerSource);
  }

  event->mPorts.AppendElements(aParam.mPorts);

  return event.forget();
}

void MessageEvent::InitMessageEvent(
    JSContext* aCx, const nsAString& aType, mozilla::CanBubble aCanBubble,
    mozilla::Cancelable aCancelable, JS::Handle<JS::Value> aData,
    const nsAString& aOrigin, const nsAString& aLastEventId,
    const Nullable<WindowProxyOrMessagePortOrServiceWorker>& aSource,
    const Sequence<OwningNonNull<MessagePort>>& aPorts) {
  NS_ENSURE_TRUE_VOID(!mEvent->mFlags.mIsBeingDispatched);

  Event::InitEvent(aType, aCanBubble, aCancelable);
  mData = aData;
  mDataTaintMarked = false;
  mDataStep = 0;
  mozilla::HoldJSObjects(this);
  mOrigin = aOrigin;
  mLastEventId = aLastEventId;

  mWindowSource = nullptr;
  mPortSource = nullptr;
  mServiceWorkerSource = nullptr;

  if (!aSource.IsNull()) {
    if (aSource.Value().IsWindowProxy()) {
      mWindowSource = aSource.Value().GetAsWindowProxy().get();
    } else if (aSource.Value().IsMessagePort()) {
      mPortSource = &aSource.Value().GetAsMessagePort();
    } else {
      mServiceWorkerSource = &aSource.Value().GetAsServiceWorker();
    }
  }

  mPorts.Clear();
  mPorts.AppendElements(aPorts);
  MessageEvent_Binding::ClearCachedPortsValue(this);
}

void MessageEvent::GetPorts(nsTArray<RefPtr<MessagePort>>& aPorts) {
  aPorts = mPorts.Clone();
}

}  // namespace mozilla::dom
