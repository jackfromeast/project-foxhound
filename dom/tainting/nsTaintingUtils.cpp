/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
/*
 * Modifications Copyright SAP SE. 2019-2021.  All rights reserved.
 */

#include "nsTaintingUtils.h"

#include "TaintUTF8.h"

#include <algorithm>
#include <cstring>
#include <iterator>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>

#include "XPathGenerator.h"
#include "js/StructuredClone.h"
#include "js/friend/BufferTaint.h"
#include "js/friend/TaintCanary.h"
#include "jsfriendapi.h"
#include "mozilla/ClearOnShutdown.h"
#include "mozilla/Logging.h"
#include "mozilla/Preferences.h"
#include "mozilla/Services.h"
#include "mozilla/StaticMutex.h"
#include "mozilla/StaticPrefs_tainting.h"
#include "mozilla/StaticPtr.h"
#include "mozilla/dom/CharacterData.h"
#include "mozilla/dom/CharacterDataBuffer.h"
#include "mozilla/dom/Document.h"
#include "mozilla/dom/FormData.h"
#include "mozilla/dom/HTMLTemplateElement.h"
#include "mozilla/dom/ScriptSettings.h"
#include "mozilla/dom/ShadowRoot.h"
#include "mozilla/dom/ToJSValue.h"
#include "mozilla/dom/TrustedScriptURL.h"
#include "mozilla/dom/URLSearchParams.h"
#include "mozilla/dom/UnionTypes.h"
#include "nsContentUtils.h"
#include "nsGkAtoms.h"
#include "nsGlobalWindowInner.h"
#include "nsIObserverService.h"
#include "nsIScriptElement.h"
#include "nsNetUtil.h"
#include "nsReadableUtils.h"
#include "nsString.h"
#include "nsThreadUtils.h"
#include "xpcpublic.h"

// Foxtrot coverage, defined in js/src/jsapi.cpp.
JS_PUBLIC_API void JS_NoteSinkCoverage(JSContext* cx, const char* sink,
                                       bool tainted, bool attacker);

#if !defined(DEBUG) && !defined(MOZ_ENABLE_JS_DUMP)
#  include "mozilla/StaticPrefs_browser.h"
#endif

using namespace mozilla;
using namespace mozilla::dom;

static LazyLogModule gTaintLog("Taint");

namespace {

// Maps a source or sink name, as passed to MarkTaintSource / ReportTaintSink,
// to the static pref that enables it. Tables must be sorted by name.
struct TaintPref {
  std::string_view mName;
  bool (*mIsEnabled)();
};

constexpr TaintPref kSourcePrefs[] = {
    {"HashChangeEvent", StaticPrefs::tainting_source_HashChangeEvent},
    {"MessageEvent", StaticPrefs::tainting_source_MessageEvent},
    {"MessageEvent.origin", StaticPrefs::tainting_source_MessageEvent_origin},
    {"NavigationDestination.url", StaticPrefs::tainting_source_NavigationDestination_url},
    {"NavigationHistoryEntry.url", StaticPrefs::tainting_source_NavigationHistoryEntry_url},
    {"PushMessageData", StaticPrefs::tainting_source_PushMessageData},
    {"PushSubscription.endpoint", StaticPrefs::tainting_source_PushSubscription_endpoint},
    {"StorageEvent", StaticPrefs::tainting_source_StorageEvent},
    {"WebSocket.MessageEvent.data", StaticPrefs::tainting_source_WebSocket_MessageEvent_data},
    {"WorkerLocation.hash", StaticPrefs::tainting_source_WorkerLocation},
    {"WorkerLocation.host", StaticPrefs::tainting_source_WorkerLocation},
    {"WorkerLocation.hostname", StaticPrefs::tainting_source_WorkerLocation},
    {"WorkerLocation.href", StaticPrefs::tainting_source_WorkerLocation},
    {"WorkerLocation.origin", StaticPrefs::tainting_source_WorkerLocation},
    {"WorkerLocation.pathname", StaticPrefs::tainting_source_WorkerLocation},
    {"WorkerLocation.port", StaticPrefs::tainting_source_WorkerLocation},
    {"WorkerLocation.protocol", StaticPrefs::tainting_source_WorkerLocation},
    {"WorkerLocation.search", StaticPrefs::tainting_source_WorkerLocation},
    {"XMLHttpRequest.response", StaticPrefs::tainting_source_XMLHttpRequest_response},
    {"XMLHttpRequest.response(json)", StaticPrefs::tainting_source_XMLHttpRequest_response_json},
    {"canary", StaticPrefs::tainting_source_canary},
    {"cookieStore.get", StaticPrefs::tainting_source_cookieStore},
    {"document.baseURI", StaticPrefs::tainting_source_document_baseURI},
    {"document.cookie", StaticPrefs::tainting_source_document_cookie},
    {"document.documentURI", StaticPrefs::tainting_source_document_documentURI},
    {"document.elementFromPoint", StaticPrefs::tainting_source_document_elementFromPoint},
    {"document.elementsFromPoint", StaticPrefs::tainting_source_document_elementsFromPoint},
    {"document.getElementById", StaticPrefs::tainting_source_document_getElementById},
    {"document.getElementsByClassName", StaticPrefs::tainting_source_document_getElementsByClassName},
    {"document.getElementsByTagName", StaticPrefs::tainting_source_document_getElementsByTagName},
    {"document.getElementsByTagNameNS", StaticPrefs::tainting_source_document_getElementsByTagNameNS},
    {"document.querySelector", StaticPrefs::tainting_source_document_querySelector},
    {"document.querySelectorAll", StaticPrefs::tainting_source_document_querySelectorAll},
    {"document.referrer", StaticPrefs::tainting_source_document_referrer},
    {"element.attribute", StaticPrefs::tainting_source_element_attribute},
    {"element.closest", StaticPrefs::tainting_source_element_closest},
    {"element.text", StaticPrefs::tainting_source_element_text},
    {"fetch.json()", StaticPrefs::tainting_source_fetch_json},
    {"fetch.text()", StaticPrefs::tainting_source_fetch_text},
    {"input.value", StaticPrefs::tainting_source_input_value},
    {"localStorage.getItem", StaticPrefs::tainting_source_localStorage_getItem},
    {"location.hash", StaticPrefs::tainting_source_location_hash},
    {"location.host", StaticPrefs::tainting_source_location_host},
    {"location.hostname", StaticPrefs::tainting_source_location_hostname},
    {"location.href", StaticPrefs::tainting_source_location_href},
    {"location.origin", StaticPrefs::tainting_source_location_origin},
    {"location.pathname", StaticPrefs::tainting_source_location_pathname},
    {"location.port", StaticPrefs::tainting_source_location_port},
    {"location.protocol", StaticPrefs::tainting_source_location_protocol},
    {"location.search", StaticPrefs::tainting_source_location_search},
    {"script.innerHTML", StaticPrefs::tainting_source_script_innerHTML},
    {"select.value", StaticPrefs::tainting_source_element_attribute},
    {"server.reflection", StaticPrefs::tainting_source_server_reflection},
    {"sessionStorage.getItem", StaticPrefs::tainting_source_sessionStorage_getItem},
    {"textarea.value", StaticPrefs::tainting_source_textarea_value},
    {"window.name", StaticPrefs::tainting_source_window_name},
};

constexpr TaintPref kSinkPrefs[] = {
    {"Blob", StaticPrefs::tainting_sink_Blob},
    {"BroadcastChannel.postMessage",
     StaticPrefs::tainting_sink_BroadcastChannel_postMessage},
    {"CSSStyleSheet.insertRule",
     StaticPrefs::tainting_sink_CSSStyleSheet_insertRule},
    {"CSSStyleSheet.replace", StaticPrefs::tainting_sink_CSSStyleSheet_replace},
    {"EventSource", StaticPrefs::tainting_sink_EventSource},
    {"Function.ctor", StaticPrefs::tainting_sink_Function_ctor},
    {"MessagePort.postMessage",
     StaticPrefs::tainting_sink_MessagePort_postMessage},
    {"Range.createContextualFragment(fragment)",
     StaticPrefs::tainting_sink_Range_createContextualFragment_fragment},
    {"Range.insertNode", StaticPrefs::tainting_sink_Range_insertNode},
    {"Range.surroundContents",
     StaticPrefs::tainting_sink_Range_surroundContents},
    {"SharedWorker", StaticPrefs::tainting_sink_SharedWorker},
    {"WebSocket", StaticPrefs::tainting_sink_WebSocket},
    {"WebSocket.send", StaticPrefs::tainting_sink_WebSocket_send},
    {"WebTransport", StaticPrefs::tainting_sink_WebTransport},
    {"Worker", StaticPrefs::tainting_sink_Worker},
    {"Worklet.addModule", StaticPrefs::tainting_sink_Worklet_addModule},
    {"XMLHttpRequest.open(password)",
     StaticPrefs::tainting_sink_XMLHttpRequest_open_password},
    {"XMLHttpRequest.open(url)",
     StaticPrefs::tainting_sink_XMLHttpRequest_open_url},
    {"XMLHttpRequest.open(username)",
     StaticPrefs::tainting_sink_XMLHttpRequest_open_username},
    {"XMLHttpRequest.send", StaticPrefs::tainting_sink_XMLHttpRequest_send},
    {"XMLHttpRequest.setRequestHeader(name)",
     StaticPrefs::tainting_sink_XMLHttpRequest_setRequestHeader_name},
    {"XMLHttpRequest.setRequestHeader(value)",
     StaticPrefs::tainting_sink_XMLHttpRequest_setRequestHeader_value},
    {"a.href", StaticPrefs::tainting_sink_a_href},
    {"a.ping", StaticPrefs::tainting_sink_a_ping},
    {"area.href", StaticPrefs::tainting_sink_area_href},
    {"area.ping", StaticPrefs::tainting_sink_area_ping},
    {"base.href", StaticPrefs::tainting_sink_base_href},
    {"button.formAction", StaticPrefs::tainting_sink_button_formAction},
    {"client.navigate", StaticPrefs::tainting_sink_client_navigate},
    {"clients.openWindow", StaticPrefs::tainting_sink_clients_openWindow},
    {"cookieStore.delete", StaticPrefs::tainting_sink_cookieStore_delete},
    {"cookieStore.set", StaticPrefs::tainting_sink_cookieStore_set},
    {"document.cookie", StaticPrefs::tainting_sink_document_cookie},
    {"document.execCommand", StaticPrefs::tainting_sink_document_execCommand},
    {"document.write", StaticPrefs::tainting_sink_document_write},
    {"document.writeln", StaticPrefs::tainting_sink_document_writeln},
    {"element.after", StaticPrefs::tainting_sink_element_after},
    {"element.append", StaticPrefs::tainting_sink_element_append},
    {"element.appendChild", StaticPrefs::tainting_sink_element_appendChild},
    {"element.before", StaticPrefs::tainting_sink_element_before},
    {"element.insertAdjacentElement",
     StaticPrefs::tainting_sink_element_insertAdjacentElement},
    {"element.insertBefore", StaticPrefs::tainting_sink_element_insertBefore},
    {"element.prepend", StaticPrefs::tainting_sink_element_prepend},
    {"element.replaceChild", StaticPrefs::tainting_sink_element_replaceChild},
    {"element.replaceChildren",
     StaticPrefs::tainting_sink_element_replaceChildren},
    {"element.replaceWith", StaticPrefs::tainting_sink_element_replaceWith},
    {"element.setAttribute", StaticPrefs::tainting_sink_element_setAttribute},
    {"element.setAttribute(name)",
     StaticPrefs::tainting_sink_element_setAttribute_name},
    {"element.style", StaticPrefs::tainting_sink_element_style},
    {"embed.src", StaticPrefs::tainting_sink_embed_src},
    {"eval", StaticPrefs::tainting_sink_eval},
    {"eventHandler", StaticPrefs::tainting_sink_eventHandler},
    {"fetch.body", StaticPrefs::tainting_sink_fetch_body},
    {"fetch.header(key)", StaticPrefs::tainting_sink_fetch_header_key},
    {"fetch.header(value)", StaticPrefs::tainting_sink_fetch_header_value},
    {"fetch.url", StaticPrefs::tainting_sink_fetch_url},
    {"form.action", StaticPrefs::tainting_sink_form_action},
    {"frame.src", StaticPrefs::tainting_sink_frame_src},
    {"history.pushState", StaticPrefs::tainting_sink_history_pushState},
    {"history.replaceState", StaticPrefs::tainting_sink_history_replaceState},
    {"iframe.src", StaticPrefs::tainting_sink_iframe_src},
    {"iframe.srcdoc", StaticPrefs::tainting_sink_iframe_srcdoc},
    {"img.src", StaticPrefs::tainting_sink_img_src},
    {"img.srcset", StaticPrefs::tainting_sink_img_srcset},
    {"import()", StaticPrefs::tainting_sink_import},
    {"importScripts", StaticPrefs::tainting_sink_importScripts},
    {"innerHTML", StaticPrefs::tainting_sink_innerHTML},
    {"input.src", StaticPrefs::tainting_sink_input_src},
    {"insertAdjacentHTML", StaticPrefs::tainting_sink_insertAdjacentHTML},
    {"insertAdjacentText", StaticPrefs::tainting_sink_insertAdjacentText},
    {"link.href", StaticPrefs::tainting_sink_link_href},
    {"localStorage.setItem", StaticPrefs::tainting_sink_localStorage_setItem},
    {"localStorage.setItem(key)",
     StaticPrefs::tainting_sink_localStorage_setItem_key},
    {"location.assign", StaticPrefs::tainting_sink_location_assign},
    {"location.hash", StaticPrefs::tainting_sink_location_hash},
    {"location.host", StaticPrefs::tainting_sink_location_host},
    {"location.hostname", StaticPrefs::tainting_sink_location_hostname},
    {"location.href", StaticPrefs::tainting_sink_location_href},
    {"location.pathname", StaticPrefs::tainting_sink_location_pathname},
    {"location.port", StaticPrefs::tainting_sink_location_port},
    {"location.protocol", StaticPrefs::tainting_sink_location_protocol},
    {"location.replace", StaticPrefs::tainting_sink_location_replace},
    {"location.search", StaticPrefs::tainting_sink_location_search},
    {"media.src", StaticPrefs::tainting_sink_media_src},
    {"navigation.navigate", StaticPrefs::tainting_sink_navigation_navigate},
    {"navigator.sendBeacon(body)",
     StaticPrefs::tainting_sink_navigator_sendBeacon_body},
    {"navigator.sendBeacon(url)",
     StaticPrefs::tainting_sink_navigator_sendBeacon_url},
    {"navigator.serviceWorker.register(scope)",
     StaticPrefs::tainting_sink_navigator_serviceWorker_register_scope},
    {"navigator.serviceWorker.register(url)",
     StaticPrefs::tainting_sink_navigator_serviceWorker_register_url},
    {"object.data", StaticPrefs::tainting_sink_object_data},
    {"outerHTML", StaticPrefs::tainting_sink_outerHTML},
    {"script.innerHTML", StaticPrefs::tainting_sink_script_innerHTML},
    {"script.src", StaticPrefs::tainting_sink_script_src},
    {"script.text", StaticPrefs::tainting_sink_script_text},
    {"script.textContent", StaticPrefs::tainting_sink_script_textContent},
    {"sessionStorage.setItem",
     StaticPrefs::tainting_sink_sessionStorage_setItem},
    {"sessionStorage.setItem(key)",
     StaticPrefs::tainting_sink_sessionStorage_setItem_key},
    {"setHTMLUnsafe", StaticPrefs::tainting_sink_setHTMLUnsafe},
    {"setInterval", StaticPrefs::tainting_sink_setInterval},
    {"setTimeout", StaticPrefs::tainting_sink_setTimeout},
    {"source.src", StaticPrefs::tainting_sink_source_src},
    {"source.srcset", StaticPrefs::tainting_sink_source_srcset},
    {"style.textContent", StaticPrefs::tainting_sink_style_textContent},
    {"track.src", StaticPrefs::tainting_sink_track_src},
    {"video.poster", StaticPrefs::tainting_sink_video_poster},
    {"window.open", StaticPrefs::tainting_sink_window_open},
    {"window.postMessage", StaticPrefs::tainting_sink_window_postMessage},
};

constexpr bool TaintPrefLess(const TaintPref& aA, const TaintPref& aB) {
  return aA.mName < aB.mName;
}

static_assert(std::is_sorted(std::begin(kSourcePrefs), std::end(kSourcePrefs),
                             TaintPrefLess));
static_assert(std::is_sorted(std::begin(kSinkPrefs), std::end(kSinkPrefs),
                             TaintPrefLess));

constexpr bool IsSourceName(std::string_view aName) {
  return std::binary_search(std::begin(kSourcePrefs), std::end(kSourcePrefs),
                            TaintPref{aName, nullptr}, TaintPrefLess);
}

static_assert(std::all_of(std::begin(kAttackerSources),
                          std::end(kAttackerSources), IsSourceName),
              "every attacker source must be a source with a pref");
static_assert(std::all_of(std::begin(kCompareOnlySources),
                          std::end(kCompareOnlySources), IsSourceName),
              "every compare-only source must be a source with a pref");

// Names without a pref are always enabled.
template <size_t N>
bool IsTaintPrefEnabled(const TaintPref (&aPrefs)[N], std::string_view aName) {
  const TaintPref* it = std::lower_bound(
      std::begin(aPrefs), std::end(aPrefs), aName,
      [](const TaintPref& aPref, std::string_view aKey) {
        return aPref.mName < aKey;
      });
  return it == std::end(aPrefs) || it->mName != aName || it->mIsEnabled();
}

}  // namespace

inline bool isSinkActive(const char* name) {
  return StaticPrefs::tainting_active() && IsTaintPrefEnabled(kSinkPrefs, name);
}

// Taint tracking exists to follow attacker-controlled data through web content.
// Privileged browser code has no such input, so a flow found there is a false
// positive by construction -- and the browser's own UI scripts trip plenty of
// them (tabgroup-menu.js, moz-button-group.mjs and browser-sync.js each report
// several on every startup), which costs a console pair per report and buries
// real content findings.
//
// Only *sources* are suppressed. Sinks stay active, so a flow that originates in
// content and is later handed to privileged code is still reported.
inline bool isChromeCaller() {
  JSContext* cx = nsContentUtils::GetCurrentJSContext();
  if (!cx) {
    // No JSAPI on the stack: not a script-initiated read, so nothing to skip.
    return false;
  }
  return nsContentUtils::ThreadsafeIsSystemCaller(cx);
}

inline bool isSourceActive(const char* name) {
  if (StaticPrefs::tainting_skipChromeSources() && isChromeCaller()) {
    return false;
  }
  return StaticPrefs::tainting_active() && IsTaintPrefEnabled(kSourcePrefs, name);
}

static TaintOperation GetTaintOperation(JSContext *cx, const char* name)
{
  if (cx) {
    return JS_GetTaintOperation(cx, name);
  }

  return TaintOperation(name);
}

static TaintOperation GetTaintOperation(JSContext *cx, const char* name, const nsAString& arg)
{
  if (cx && JS::CurrentGlobalOrNull(cx)) {
    JS::Rooted<JS::Value> argval(cx);
    if (mozilla::dom::ToJSValue(cx, arg, &argval)) {
      return JS_GetTaintOperationFullArgs(cx, name, argval);
    }
    // Foxhound: a source is marked inside getters that do not throw.
    JS_ClearPendingException(cx);
  }

  return TaintOperation(name);
}

static TaintOperation GetTaintOperation(JSContext *cx, const char* name, const nsACString& arg)
{
  if (cx && JS::CurrentGlobalOrNull(cx)) {
    JS::Rooted<JS::Value> argval(cx);
    if (mozilla::dom::ToJSValue(cx, arg, &argval)) {
      return JS_GetTaintOperationFullArgs(cx, name, argval);
    }
  }

  return TaintOperation(name);
}

static TaintOperation GetTaintOperation(JSContext *cx, const char* name, const nsTArray<nsString> &args)
{
  if (cx && JS::CurrentGlobalOrNull(cx)) {
    std::vector<std::u16string> texts;
    texts.reserve(args.Length());
    for (const nsString& arg : args) {
      texts.emplace_back(arg.get(), arg.Length());
    }
    return TaintOperation(name, JS_GetTaintLocation(cx), std::move(texts));
  }

  return TaintOperation(name);
}

static TaintOperation GetTaintOperation(JSContext *cx, const char* name, const nsTArray<nsCString> &args)
{
  if (cx && JS::CurrentGlobalOrNull(cx)) {
    JS::Rooted<JS::Value> argval(cx);

    if (mozilla::dom::ToJSValue(cx, args, &argval)) {
      return JS_GetTaintOperationFullArgs(cx, name, argval);
    }
  }

  return TaintOperation(name);
}

// Foxhound: stands in for the address of an element without a parent in taint
// reports, which page script can read. Each document numbers these elements
// from 1 and keeps the last number under the same property. The property does
// not move with an adopted element, so its new document numbers it again.
static uint64_t TaintElementNumber(const mozilla::dom::Element* aElement) {
  RefPtr<nsAtom> property = NS_AtomizeMainThread(u"foxhoundTaintNumber"_ns);
  uintptr_t number =
      reinterpret_cast<uintptr_t>(aElement->GetProperty(property));
  if (!number) {
    mozilla::dom::Document* document = aElement->OwnerDoc();
    number = reinterpret_cast<uintptr_t>(document->GetProperty(property)) + 1;
    document->SetProperty(property, reinterpret_cast<void*>(number));
    const_cast<mozilla::dom::Element*>(aElement)->SetProperty(
        property, reinterpret_cast<void*>(number));
  }
  return number;
}

// Foxhound: appends aValue with each '"' escaped, at most aMax characters of
// it, in one pass.
static void AppendEscapedQuotes(const nsAString& aValue, uint32_t aMax,
                                nsAString& aOut) {
  uint32_t length = std::min<uint32_t>(aValue.Length(), aMax);
  for (uint32_t i = 0; i < length; i++) {
    if (aValue[i] == char16_t('"')) {
      aOut.Append(char16_t('\\'));
    }
    aOut.Append(aValue[i]);
  }
  if (length < aValue.Length()) {
    aOut.AppendLiteral("...");
  }
}

// Each attribute value in the description of an element without a parent.
static constexpr uint32_t kDescribedValueCut = 256;

// Foxhound: Element::Describe with TaintElementNumber in place of the address.
static void DescribeElementWithoutParent(const mozilla::dom::Element* aElement,
                                         nsAString& aOut) {
  aOut.Append(aElement->NodeInfo()->QualifiedName());
  aOut.Append(u'@');
  aOut.AppendInt(TaintElementNumber(aElement));
  for (uint32_t i = 0; i < aElement->GetAttrCount(); i++) {
    mozilla::dom::BorrowedAttrInfo attr = aElement->GetAttrInfoAt(i);
    nsAutoString name;
    attr.mName->GetQualifiedName(name);
    nsAutoString value;
    attr.mValue->ToString(value);
    aOut.Append(u' ');
    aOut.Append(name);
    aOut.AppendLiteral("=\"");
    AppendEscapedQuotes(value, kDescribedValueCut, aOut);
    aOut.Append(u'"');
  }
}

static void DescribeElement(const nsINode* node, nsAString& aInput)
{
  aInput.Truncate();
  // Past XPCOMShutdownFinal, ClearOnShutdown singletons such as
  // nsNameSpaceManager are cleared and final CC unlink has already cleared
  // document properties; off-main-thread callers (e.g. Stylo) also cannot
  // call PastShutdownPhase or mutate node properties.
  if (!node || !NS_IsMainThread() ||
      PastShutdownPhase(ShutdownPhase::XPCOMShutdownFinal)) {
    return;
  }
  // Disable any taint sources for elements to prevent recursion
  XPathGenerator::Generate(node, aInput, false);
  if (aInput.IsEmpty()) {
    if (node->IsElement()) {
      DescribeElementWithoutParent(node->AsElement(), aInput);
    }
  }
}

static TaintOperation GetTaintOperation(JSContext *cx, const char* name, const nsINode* node)
{
  if (node) {
    nsTArray<nsString> args;
    nsAutoString elementDesc;

    DescribeElement(node, elementDesc);
    args.AppendElement(elementDesc);

    return GetTaintOperation(cx, name, args);
  }

  return TaintOperation(name);
}

static TaintOperation GetTaintOperation(JSContext *cx, const char* name, const nsINode* node,
                                        const nsAString &str, const nsAString &attr)
{
  if (node) {
    nsTArray<nsString> args;

    nsAutoString elementDesc;
    DescribeElement(node, elementDesc);
    args.AppendElement(elementDesc);

    nsAutoString attributeName;
    attributeName.Append(attr);
    attributeName.AppendLiteral("=\"");
    AppendEscapedQuotes(str, UINT32_MAX, attributeName);
    attributeName.Append('"');
    args.AppendElement(attributeName);

    return GetTaintOperation(cx, name, args);
  }

  return TaintOperation(name);
}

TaintOperation GetTaintOperation(const char* name)
{
  return GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name);
}

TaintLocation GetTaintLocation() {
  return JS_GetTaintLocation(nsContentUtils::GetCurrentJSContext());
}

AutoPlaceOfRequest::AutoPlaceOfRequest(JSContext* cx,
                                       const TaintLocation& location)
    : mCx(cx) {
  JS_SetFallbackTaintLocation(mCx, location);
}

AutoPlaceOfRequest::~AutoPlaceOfRequest() {
  JS_SetFallbackTaintLocation(mCx, TaintLocation());
}

// How long a text is for the page, which counts UTF-16 units.
static uint32_t LengthInPage(const nsACString& str) {
  return TaintUTF16Length(std::string_view(str.BeginReading(), str.Length()));
}

static uint32_t LengthInPage(const nsAString& str) { return str.Length(); }

static uint32_t LengthInPage(const mozilla::dom::DOMString& str) {
  return str.Length();
}

static nsresult MarkTaintOperation(JSContext *cx, nsACString &str, const char* name, uint32_t lengthBefore)
{
  if (str.isTainted()) {
    auto op = GetTaintOperation(cx, name);
    op.setLengths(lengthBefore, LengthInPage(str));
    str.Taint().extend(op);
  }
  return NS_OK;
}

nsresult MarkTaintOperation(nsACString &str, const char* name, uint32_t lengthBefore)
{
  return MarkTaintOperation(nsContentUtils::GetCurrentJSContext(), str, name, lengthBefore);
}

static nsresult MarkTaintOperation(JSContext *cx, nsAString &str, const char* name, uint32_t lengthBefore)
{
  if (str.isTainted()) {
    auto op = GetTaintOperation(cx, name);
    op.setLengths(lengthBefore, LengthInPage(str));
    str.Taint().extend(op);
  }
  return NS_OK;
}

nsresult MarkTaintOperation(nsAString &str, const char* name, const nsINode* node)
{
  if (str.isTainted()) {
    TaintOperation op = GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name, node);
    op.setLength(LengthInPage(str));
    str.Taint().extend(op);
  }
  return NS_OK;
}

nsresult MarkTaintOperation(nsAString &str, const char* name, uint32_t lengthBefore)
{
  return MarkTaintOperation(nsContentUtils::GetCurrentJSContext(), str, name, lengthBefore);
}

static nsresult MarkTaintOperation(JSContext *cx, nsAString &str, const char* name, const nsTArray<nsString> &args)
{
  if (str.isTainted()) {
    auto op = GetTaintOperation(cx, name, args);
    op.setLength(LengthInPage(str));
    str.Taint().extend(op);
  }
  return NS_OK;
}

nsresult MarkTaintOperation(nsAString &str, const char* name, const nsTArray<nsString> &args)
{
  return MarkTaintOperation(nsContentUtils::GetCurrentJSContext(), str, name, args);
}

static nsresult MarkTaintOperation(JSContext *cx, nsACString &str, const char* name, const nsTArray<nsString> &args)
{
  if (str.isTainted()) {
    auto op = GetTaintOperation(cx, name, args);
    op.setLength(LengthInPage(str));
    str.Taint().extend(op);
  }
  return NS_OK;
}

nsresult MarkTaintOperation(nsACString &str, const char* name, const nsTArray<nsString> &args)
{
  return MarkTaintOperation(nsContentUtils::GetCurrentJSContext(), str, name, args);
}

static nsresult MarkTaintOperation(JSContext *cx, nsCString &str, const char* name, const nsTArray<nsCString> &args)
{
  if (str.isTainted()) {
    auto op = GetTaintOperation(cx, name, args);
    op.setLength(LengthInPage(str));
    str.Taint().extend(op);
  }
  return NS_OK;
}

nsresult MarkTaintOperation(nsCString &str, const char* name, const nsTArray<nsCString> &args)
{
  return MarkTaintOperation(nsContentUtils::GetCurrentJSContext(), str, name, args);
}

nsresult MarkTaintOperation(nsACString &str, const char* name, const nsACString &arg, uint32_t lengthBefore)
{
  if (str.isTainted()) {
    auto op = GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name, arg);
    if (CollectAttackerSourceMask(arg.Taint()) & kSecretAttackerSourceMask) {
      op.hideArguments();
    }
    op.setLengths(lengthBefore, LengthInPage(str));
    str.Taint().extend(op);
  }
  return NS_OK;
}

void MoveTaintOperationHere(nsACString &str, std::initializer_list<const char*> names)
{
  JSContext* cx = nsContentUtils::GetCurrentJSContext();
  if (!cx || !str.isTainted()) {
    return;
  }
  const TaintLocation here = JS_GetTaintLocation(cx);
  SafeStringTaint taint;
  // Ranges of one step or one flow go on sharing it.
  SharedTaintOperation oldStep, step;
  const TaintNode* oldHead = nullptr;
  TaintFlow flow;
  for (const TaintRange& range : str.Taint()) {
    TaintNode* head = range.flow().head();
    const auto name = std::find_if(names.begin(), names.end(), [&](const char* one) {
      return strcmp(head->operation().name(), one) == 0;
    });
    if (name == names.end()) {
      taint.append(range);
      continue;
    }
    if (head->sharedOperation() != oldStep) {
      oldStep = head->sharedOperation();
      auto moved = std::make_shared<TaintOperation>(*name, here, oldStep->arguments());
      if (oldStep->isSource()) {
        moved->setSource();
      }
      step = std::move(moved);
    }
    if (head != oldHead) {
      oldHead = head;
      flow = TaintFlow(new TaintNode(head->parent(), step, head->marks()));
    }
    taint.append(TaintRange(range.begin(), range.end(), flow));
  }
  str.AssignTaint(taint);
}

static nsresult MarkTaintSource(nsAString &str, TaintOperation operation) {
  operation.setSource();
  operation.setLength(LengthInPage(str));
  str.Taint().overlay(0, str.Length(), operation);
  return NS_OK;
}

static nsresult MarkTaintSource(nsACString &str, TaintOperation operation) {
  operation.setSource();
  operation.setLength(LengthInPage(str));
  str.Taint().overlay(0, str.Length(), operation);
  return NS_OK;
}

static nsresult MarkTaintSource(mozilla::dom::DOMString &str, TaintOperation operation) {
  operation.setSource();
  operation.setLength(LengthInPage(str));
  str.Taint().overlay(0, str.Length(), operation);
  return NS_OK;
}

nsresult MarkTaintSource(JSContext* cx, JS::MutableHandle<JS::Value> aValue, const char* name) {
  if (isSourceActive(name)) {
    TaintOperation op = GetTaintOperation(cx, name);
    op.setSource();
    JS_MarkTaintSource(cx, aValue, op);
  }
  return NS_OK;
}

uint32_t MarkTaintSource(JSContext* cx, JS::MutableHandle<JS::Value> aValue, const char* name, const nsAString &arg)
{
  if (!isSourceActive(name)) {
    return 0;
  }
  TaintOperation op = GetTaintOperation(cx, name, arg);
  op.setSource();
  JS_MarkTaintSource(cx, aValue, op);
  return op.number();
}

uint32_t MarkTaintSourceWithoutBytes(JSContext* cx, JS::MutableHandle<JS::Value> aValue, const char* name, const nsAString &arg)
{
  if (!isSourceActive(name)) {
    return 0;
  }
  TaintOperation op = GetTaintOperation(cx, name, arg);
  op.setSource();
  JS::MarkTaintSourceWithoutBytes(cx, aValue, op);
  return op.number();
}

nsresult MarkTaintSource(nsAString &str, const char* name)
{
  if (isSourceActive(name)) {
    return MarkTaintSource(str, GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name));
  }
  return NS_OK;
}

nsresult MarkTaintSource(nsACString &str, const char* name)
{
  if (isSourceActive(name)) {
    return MarkTaintSource(str, GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name));
  }
  return NS_OK;
}

struct InputPart {
  uint32_t mBegin;
  uint32_t mEnd;
  uint32_t mSources;
  bool operator==(const InputPart&) const = default;
};

static nsTArray<InputPart> InputParts(const StringTaint& aTaint,
                                      uint32_t aIgnoredSources) {
  nsTArray<InputPart> parts;
  for (const TaintRange& range : aTaint) {
    const TaintNode* head = range.flow().head();
    const uint32_t sources =
        head ? head->attackerSourceMask() & ~aIgnoredSources : 0;
    if (!sources) {
      continue;
    }
    if (!parts.IsEmpty() && parts.LastElement().mEnd == range.begin() &&
        parts.LastElement().mSources == sources) {
      parts.LastElement().mEnd = range.end();
    } else {
      parts.AppendElement(InputPart{range.begin(), range.end(), sources});
    }
  }
  return parts;
}

bool HaveSameInputs(const StringTaint& aOne, const StringTaint& aOther,
                    uint32_t aIgnoredSources) {
  return InputParts(aOne, aIgnoredSources) ==
         InputParts(aOther, aIgnoredSources);
}

// The length of the origin that the text of uri begins with, when it is the
// one of page, else 0. A page in a sandbox has the origin that it had without.
static uint32_t OwnOriginLength(nsIURI* uri, nsIPrincipal* page) {
  nsCOMPtr<nsIPrincipal> precursor = page ? page->GetPrecursorPrincipal() : nullptr;
  if (precursor) {
    page = precursor;
  }
  bool hasUserPass = false;
  bool isOwn = false;
  nsAutoCString origin;
  if (!uri || !page || !net::SchemeIsHttpOrHttps(uri) ||
      NS_FAILED(uri->GetHasUserPass(&hasUserPass)) || hasUserPass ||
      NS_FAILED(page->IsSameOrigin(uri, &isOwn)) || !isOwn ||
      NS_FAILED(uri->GetPrePath(origin))) {
    return 0;
  }
  return origin.Length();
}

template <typename CharT>
static nsresult MarkTaintSourceAddress(nsTSubstring<CharT>& str, const char* name, uint32_t originLength) {
  constexpr const char* kOrigin = "location.origin";
  TaintOperation operation = GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name);
  if (originLength > str.Length() ||
      CollectAttackerSourceMask(str.Taint().safeSubTaint(0, originLength)) != 0u) {
    originLength = 0;
  }
  if (originLength > 0 && isSourceActive(kOrigin)) {
    TaintOperation origin(kOrigin, operation.location());
    origin.setSource();
    origin.setLength(LengthInPage(str));
    str.Taint().overlay(0, originLength, origin);
  }
  operation.setSource();
  operation.setLength(LengthInPage(str));
  str.Taint().overlay(originLength, str.Length(), operation);
  return NS_OK;
}

nsresult MarkTaintSourceAddress(nsAString &str, const char* name, uint32_t originLength)
{
  if (isSourceActive(name)) {
    return MarkTaintSourceAddress<char16_t>(str, name, originLength);
  }
  return NS_OK;
}

nsresult MarkTaintSourceAddress(nsAString &str, const char* name, nsIURI* uri, nsIPrincipal* page)
{
  if (isSourceActive(name)) {
    return MarkTaintSourceAddress<char16_t>(str, name, OwnOriginLength(uri, page));
  }
  return NS_OK;
}

nsresult MarkTaintSourceAddress(nsACString &str, const char* name, nsIURI* uri, nsIPrincipal* page)
{
  if (isSourceActive(name)) {
    return MarkTaintSourceAddress<char>(str, name, OwnOriginLength(uri, page));
  }
  return NS_OK;
}

// The document whose address the page of |document| has. A document without a
// window, as of DOMParser, belongs to a page as well. One of srcdoc or
// about:blank has the base of the page around it.
static const Document* PageOf(const Document& document)
{
  nsIGlobalObject* global = document.GetScopeObject();
  nsPIDOMWindowInner* window = global ? global->GetAsInnerWindow() : nullptr;
  const Document* page = window ? window->GetExtantDoc() : nullptr;
  while (page && page->GetInProcessParentDocument() &&
         (page->IsSrcdocDocument() || NS_IsAboutBlank(page->GetDocumentURI()))) {
    page = page->GetInProcessParentDocument();
  }
  return page;
}

// Not so for the document of an XMLHttpRequest, or a base that a <base> tells.
static bool IsAddressOfPage(nsIURI* uri, const Document* page)
{
  bool isEqual = false;
  return uri && page && net::SchemeIsHttpOrHttps(uri) &&
         NS_SUCCEEDED(uri->EqualsExceptRef(page->GetDocumentURI(), &isEqual)) && isEqual;
}

void MarkAddressOfPage(nsAString& str, const Document& document)
{
  nsIURI* uri = document.GetDocumentURI();
  if (IsAddressOfPage(uri, PageOf(document))) {
    MarkTaintSourceAddress(str, "location.href", uri, document.NodePrincipal());
  }
}

already_AddRefed<nsIURI> BaseForReference(nsIURI* base, const nsAString& reference, const Document& document)
{
  nsCOMPtr<nsIURI> result = base;
  const auto isBlank = [](char16_t c) { return c <= ' '; };
  const char16_t* first = std::find_if_not(reference.BeginReading(), reference.EndReading(), isBlank);
  if (first != reference.EndReading() && *first != '#') {
    return result.forget();
  }
  const Document* page = PageOf(document);
  nsAutoCString spec;
  nsCOMPtr<nsIURI> marked;
  if (!IsAddressOfPage(base, page) || NS_FAILED(base->GetSpec(spec)) ||
      // A script wrote a <base> with this address, which has its inputs already.
      (base != page->GetDocumentURI() && CollectAttackerSourceMask(spec.Taint()))) {
    return result.forget();
  }
  if (NS_SUCCEEDED(MarkTaintSourceAddress(spec, "location.href", base, document.NodePrincipal())) &&
      NS_SUCCEEDED(NS_NewURI(getter_AddRefs(marked), spec))) {
    result = std::move(marked);
  }
  return result.forget();
}

nsresult MarkTaintSource(nsAString &str, const char* name, const nsAString &arg)
{
  if (isSourceActive(name)) {
    return MarkTaintSource(str, GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name, arg));
  }
  return NS_OK;
}

static nsresult MarkTaintSource(TaintFlow &flow, TaintOperation operation) {
  operation.setSource();
  flow.extend(operation);
  return NS_OK;
}

nsresult MarkTaintSource(TaintFlow &flow, const char* name, const nsAString &arg)
{
  if (isSourceActive(name)) {
    flow.extend(GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name, arg));
  }
  return NS_OK;
}

nsresult MarkTaintSource(TaintFlow &flow, const char* name, const nsTArray<nsString> &arg)
{
  if (isSourceActive(name)) {
    return MarkTaintSource(flow, GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name, arg));
  }
  return NS_OK;
}

nsresult MarkTaintSource(nsAString &str, const char* name, const nsTArray<nsString> &arg)
{
  if (isSourceActive(name)) {
    return MarkTaintSource(str, GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name, arg));
  }
  return NS_OK;
}

nsresult MarkTaintSourceElement(nsAString &str, const char* name, const nsINode* node)
{
  if (isSourceActive(name)) {
    return MarkTaintSource(str, GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name, node));
  }
  return NS_OK;
}

nsresult MarkTaintSource(mozilla::dom::DOMString &str, const char* name)
{
  if (isSourceActive(name)) {
    return MarkTaintSource(str, GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name));
  }
  return NS_OK;
}

nsresult MarkTaintSource(mozilla::dom::DOMString &str, const char* name, const nsAString &arg)
{
  if (isSourceActive(name)) {
    return MarkTaintSource(str, GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name, arg));
  }
  return NS_OK;
}

nsresult MarkTaintSource(mozilla::dom::DOMString &str, const char* name, const nsTArray<nsString> &arg)
{
  if (isSourceActive(name)) {
    return MarkTaintSource(str, GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name, arg));
  }
  return NS_OK;
}

nsresult MarkTaintSourceElement(mozilla::dom::DOMString &str, const char* name, const nsINode* node)
{
  if (isSourceActive(name)) {
    return MarkTaintSource(str, GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name, node));
  }
  return NS_OK;
}

void MarkTaintSourceValue(nsAString& aValue, const char* aName,
                          const Element& aElement) {
  if (!aValue.IsEmpty()) {
    aValue.Taint().overlay(0, aValue.Length(),
                           aElement.GetSelectorTaintFlow());
    MarkTaintSourceElement(aValue, aName, &aElement);
  }
}

namespace {

// The element that a reader looks for in the markup: that of a text or a
// comment, and the one that a fragment belongs to.
const Element* ElementOfText(const nsINode& aNode) {
  const nsINode* node = &aNode;
  if (node->IsDocument()) {
    return node->AsDocument()->GetRootElement();
  }
  if (node->IsCharacterData()) {
    node = node->GetParentNode();
  }
  if (node && node->IsDocumentFragment()) {
    node = node->AsDocumentFragment()->GetHost();
  }
  return Element::FromNodeOrNull(node);
}

bool IsTextOfCode(const nsINode& aNode) {
  const nsINode* node =
      aNode.IsCharacterData() ? aNode.GetParentNode() : &aNode;
  nsCOMPtr<nsIScriptElement> script =
      do_QueryInterface(const_cast<nsINode*>(node));
  return script && script->CanRunText();
}

}  // namespace

TextWriters WritersOfText(const nsINode& aNode, TextsOf aTexts) {
  TextWriters writers;
  if (aTexts == TextsOf::Unknown) {
    return writers;
  }
  const bool isMarkup = aTexts == TextsOf::Markup;
  for (const nsINode* node = &aNode;
       node && writers != TextWriters(TextWriter::Server, TextWriter::Page);
       node = node->GetNextNode(&aNode)) {
    if (node->IsText() ||
        (node->IsComment() && (isMarkup || node == &aNode))) {
      const auto* text = CharacterData::FromNode(node);
      if (text->TextDataLength()) {
        writers +=
            text->IsTextFromServer() ? TextWriter::Server : TextWriter::Page;
      }
    } else if (isMarkup) {
      if (const auto* holder = HTMLTemplateElement::FromNode(node)) {
        writers += WritersOfText(
            *const_cast<HTMLTemplateElement*>(holder)->Content(), aTexts);
      }
    }
  }
  return writers;
}

static bool HasCharacterWithoutMark(const StringTaint& aTaint,
                                    uint32_t aLength) {
  uint32_t end = 0;
  for (const TaintRange& range : aTaint) {
    if (range.begin() > end) {
      return true;
    }
    end = range.end();
  }
  return end < aLength;
}

void MarkTextOfDocument(StringTaint& aTaint, uint32_t aLength,
                        const nsINode& aNode, const char* aRead,
                        const mozilla::FunctionRef<TextWriters()>& aWriters) {
  if (!HasCharacterWithoutMark(aTaint, aLength) ||
      !isSourceActive("element.text") || IsTextOfCode(aNode)) {
    return;
  }

  const Element* element = ElementOfText(aNode);
  nsTArray<nsString> args(3);
  DescribeElement(element, *args.AppendElement());
  args.AppendElement(NS_ConvertASCIItoUTF16(aRead));
  if (const TextWriters writers = aWriters(); !writers.isEmpty()) {
    args.AppendElement(writers.size() > 1                     ? u"mixed"_ns
                       : writers.contains(TextWriter::Server) ? u"server"_ns
                                                              : u"page"_ns);
  }
  TaintOperation source = GetTaintOperation(
      nsContentUtils::GetCurrentJSContext(), "element.text", args);
  source.setSource();

  // As for an attribute, the lookup that found the element comes first.
  TaintFlow flow = element ? element->GetSelectorTaintFlow() : TaintFlow();
  flow.extend(std::move(source));
  SafeStringTaint taint;
  uint32_t end = 0;
  for (const TaintRange& range : aTaint) {
    if (range.begin() > end) {
      taint.append(TaintRange(end, range.begin(), flow));
    }
    taint.append(range);
    end = range.end();
  }
  if (end < aLength) {
    taint.append(TaintRange(end, aLength, flow));
  }
  aTaint = std::move(taint);
}

void MarkTextOfDocument(StringTaint& aTaint, uint32_t aLength,
                        const nsINode& aNode, const char* aRead,
                        TextsOf aTexts) {
  MarkTextOfDocument(aTaint, aLength, aNode, aRead,
                     [&] { return WritersOfText(aNode, aTexts); });
}

nsresult MarkTaintSourceAttribute(nsAString &str, const char* name, const mozilla::dom::Element* element,
                                  const nsAString &attr)
{
  // Check if the element has incoming taint flows
  if (element) {
    str.Taint().overlay(0, str.Length(), element->GetSelectorTaintFlow());
  }
  if (nsContentUtils::IsInitialized() && isSourceActive(name)) {
    return MarkTaintSource(str, GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name, element, str, attr));
  }
  return NS_OK;
}

nsresult MarkTaintSourceAttribute(mozilla::dom::DOMString &str, const char* name,  const mozilla::dom::Element* element,
                                  const nsAString &attr)
{
  // Check if the element has incoming taint flows
  if (element) {
    str.Taint().overlay(0, str.Length(), element->GetSelectorTaintFlow());
  }
  if (nsContentUtils::IsInitialized() && isSourceActive(name)) {
    return MarkTaintSource(str, GetTaintOperation(nsContentUtils::GetCurrentJSContext(), name, element, str, attr));
  }
  return NS_OK;
}

bool CanaryFallbackActive() {
  return StaticPrefs::tainting_active() &&
         StaticPrefs::tainting_source_canary() && NS_IsMainThread();
}

template <typename CharT>
static bool MayHoldCanary(mozilla::Span<const CharT> aChars) {
  return aChars.Length() >= JS::kTaintCanaryLength && CanaryFallbackActive() &&
         JS::HasTaintCanary(aChars);
}

// Compare-only taint, a message origin, is no sink taint: JS_ReportTaintSink
// leaves it out, so it neither reports nor blocks a reported mark.
bool NeedsTaintSinkCheck(const nsAString& aStr) {
  return (aStr.isTainted() && HasSinkTaint(aStr.Taint())) ||
         MayHoldCanary(mozilla::Span(aStr.BeginReading(), aStr.Length()));
}

bool NeedsTaintSinkCheck(const nsACString& aStr) {
  return (aStr.isTainted() && HasSinkTaint(aStr.Taint())) ||
         MayHoldCanary(mozilla::Span(aStr.BeginReading(), aStr.Length()));
}

// Foxhound: converts and reports a string that needs a sink check, and stores
// in *aReported whether a report went out, which the reported marks follow.
template <typename Str, typename Arg>
static nsresult DispatchSinkString(JSContext* cx, const Str& str,
                                   const char* name, const Arg* arg,
                                   bool* aReported) {
  JS::Rooted<JS::Value> argval(cx, JS::NullValue());
  JS::Rooted<JS::Value> strval(cx);
  if ((arg && !mozilla::dom::ToJSValue(cx, *arg, &argval)) ||
      !mozilla::dom::ToJSValue(cx, str, &strval)) {
    JS_ClearPendingException(cx);
    return NS_ERROR_FAILURE;
  }

  *aReported = JS_ReportTaintSink(cx, strval, name, argval);
  return NS_OK;
}

// NS_ERROR_FAILURE where a report could not go out, NS_OK otherwise.
// Foxhound: the context a DOM sink reports on. A worker thread has no JSAPI
// entry for nsContentUtils to find while its script calls a DOM method, so
// the worker's own context is used.
static JSContext* TaintSinkContext() {
  if (JSContext* cx = nsContentUtils::GetCurrentJSContext()) {
    return cx;
  }
  return NS_IsMainThread() ? nullptr : mozilla::dom::danger::GetJSContext();
}

// A report runs code of the page. While that must not run, a parser or cloneNode
// sets attributes, whose flow the sink of the markup or of the insertion tells.
// Only the main thread blocks scripts, and a worker must not ask, since it would
// lose its reports whenever its page changes the document.
static nsresult CheckReportable(JSContext* cx) {
  if (!cx || !JS::CurrentGlobalOrNull(cx) ||
      (NS_IsMainThread() && !nsContentUtils::IsSafeToRunScript())) {
    return NS_ERROR_FAILURE;
  }
  return NS_OK;
}

template <typename Str, typename Arg>
static nsresult ReportSinkString(JSContext* cx, const Str& str,
                                 const char* name, const Arg* arg,
                                 bool* aReported) {
  *aReported = false;
  if (!NeedsTaintSinkCheck(str)) {
    if (cx && isSinkActive(name)) {
      JS_NoteSinkCoverage(cx, name, false, false);
    }
    return NS_OK;
  }
  nsresult rv = CheckReportable(cx);
  if (NS_FAILED(rv) || !isSinkActive(name)) {
    return rv;
  }
  return DispatchSinkString(cx, str, name, arg, aReported);
}

template <typename Arg>
static nsresult ReportTaintSinkWithArg(JSContext* cx, const nsAString& str,
                                       const char* name, const Arg& arg)
{
  bool reported;
  return ReportSinkString(cx, str, name, &arg, &reported);
}

nsresult ReportTaintSink(JSContext *cx, const nsAString &str, const char* name, const nsAString &arg)
{
  return ReportTaintSinkWithArg(cx, str, name, arg);
}

nsresult ReportTaintSink(JSContext *cx, const nsACString &str, const char* name, const nsAString &arg)
{
  bool reported;
  return ReportSinkString(cx, str, name, &arg, &reported);
}

nsresult ReportTaintSink(JSContext *cx, const nsAString &str, const char* name)
{
  bool reported;
  return ReportSinkString(cx, str, name, static_cast<const nsAString*>(nullptr),
                          &reported);
}

nsresult ReportTaintSink(JSContext *cx, const nsACString &str, const char* name)
{
  bool reported;
  return ReportSinkString(cx, str, name, static_cast<const nsAString*>(nullptr),
                          &reported);
}

nsresult ReportTaintSink(const nsAString &str, const char* name, const nsAString &arg)
{
  return ReportTaintSink(TaintSinkContext(), str, name, arg);
}

nsresult ReportTaintSink(const nsACString &str, const char* name, const nsAString &arg)
{
  return ReportTaintSink(TaintSinkContext(), str, name, arg);
}

nsresult ReportTaintSinkHeader(const nsACString& aValue, const char* aName,
                               const nsAString& aArg) {
  // Nearly every header is plain, and needs no copy.
  if (!NeedsTaintSinkCheck(aValue)) {
    return ReportTaintSink(aValue, aName, aArg);
  }
  // It widens each byte, in spite of its name, and keeps the marks.
  return ReportTaintSink(NS_ConvertASCIItoUTF16(aValue), aName, aArg);
}

// Sinks that report an attribute value of the node while it is set.
constexpr std::string_view kAttributeSinks[] = {
    "a.href",            "a.ping",       "area.href",
    "area.ping",         "base.href",    "element.style",
    "embed.src",         "eventHandler", "form.action",
    "frame.src",         "iframe.src",   "iframe.srcdoc",
    "button.formAction", "img.src",      "img.srcset",
    "input.src",         "link.href",    "media.src",
    "object.data",       "script.src",   "source.src",
    "source.srcset",     "track.src",    "video.poster"};

static bool HasRunOrLoadAttributeTaint(const Element& aElement,
                                       const nsAString& aExcept);

// The element's other attributes were not reported, so it is only marked
// when none of them carries run-or-load taint. The one of the sink has its old
// value still.
static void MarkAttributeSinkReported(const char* name, nsINode* node,
                                      const nsAString& attr) {
  const Element* element = Element::FromNodeOrNull(node);
  if (element && isSinkActive(name) &&
      std::find(std::begin(kAttributeSinks), std::end(kAttributeSinks),
                std::string_view(name)) != std::end(kAttributeSinks) &&
      !HasRunOrLoadAttributeTaint(*element, attr)) {
    MarkTaintReported(*node);
  }
}

// The attribute of a sink such as "button.formAction".
static nsString AttributeOfSink(const char* name) {
  const std::string_view sink(name);
  nsString attr;
  CopyASCIItoUTF16(mozilla::Span(sink.substr(sink.find('.') + 1)), attr);
  nsContentUtils::ASCIIToLower(attr);
  return attr;
}

static AutoDelayAttrSinks* sDelayedAttrSinks = nullptr;

static nsresult DispatchNodeSink(JSContext* cx,
                                 const AutoDelayAttrSinks::Report& report,
                                 bool* aReported) {
  nsresult rv;
  if (report.mAttribute.IsVoid()) {
    rv = DispatchSinkString(cx, report.mText, report.mName,
                            &report.mDescription, aReported);
  } else {
    const nsTArray<nsString> args = {report.mDescription, report.mAttribute};
    rv = DispatchSinkString(cx, report.mText, report.mName, &args, aReported);
  }
  if (*aReported) {
    MarkAttributeSinkReported(report.mName, report.mNode,
                              report.mAttribute.IsVoid()
                                  ? AttributeOfSink(report.mName)
                                  : report.mAttribute);
  }
  return rv;
}

// Reports now, or when what delays the sinks goes. The report holds the node,
// since it runs code of the page.
static nsresult DispatchOrDelayNodeSink(JSContext* cx,
                                        AutoDelayAttrSinks::Report&& report,
                                        bool* aReported) {
  if (sDelayedAttrSinks) {
    sDelayedAttrSinks->Add(std::move(report));
    return NS_OK;
  }
  return DispatchNodeSink(cx, report, aReported);
}

// Describes the element, an XPath, only once a report can go out.
static nsresult ReportTaintSinkAtNode(const nsAString& str, const char* name,
                                      nsINode* node, bool* aReported) {
  *aReported = false;
  if (!NeedsTaintSinkCheck(str)) {
    if (isSinkActive(name)) {
      if (JSContext* cx = nsContentUtils::GetCurrentJSContext()) {
        JS_NoteSinkCoverage(cx, name, false, false);
      }
    }
    return NS_OK;
  }
  JSContext* cx = nsContentUtils::GetCurrentJSContext();
  nsresult rv = CheckReportable(cx);
  if (NS_FAILED(rv) || !isSinkActive(name)) {
    return rv;
  }

  nsString elementDesc;
  if (node) {
    DescribeElement(node, elementDesc);
  }
  return DispatchOrDelayNodeSink(
      cx, {nsString(str), name, node, elementDesc, VoidString()}, aReported);
}

nsresult ReportTaintSink(const nsAString &str, const char* name, nsINode* node)
{
  bool reported;
  return ReportTaintSinkAtNode(str, name, node, &reported);
}

void ReportTaintSink(const TrustedScriptURLOrUSVString& aURL,
                     const char* aName) {
  const nsAString& url = aURL.IsUSVString()
                             ? aURL.GetAsUSVString()
                             : aURL.GetAsTrustedScriptURL().mData;
  ReportTaintSink(url, aName);
}

nsresult ReportTaintSinkAttribute(const nsAString& str, const char* name,
                                  Element* element, const nsAString& attr,
                                  bool* aReported) {
  bool ignored;
  bool* reported = aReported ? aReported : &ignored;
  *reported = false;
  if (!isSinkActive(name)) {
    return NS_OK;
  }
  if (!NeedsTaintSinkCheck(str)) {
    if (JSContext* cx = nsContentUtils::GetCurrentJSContext()) {
      JS_NoteSinkCoverage(cx, name, false, false);
    }
    return NS_OK;
  }
  // The parser and cloneNode set attributes while scripts are blocked, where
  // no report can go out, so skip describing the element there.
  JSContext* cx = nsContentUtils::GetCurrentJSContext();
  nsresult rv = CheckReportable(cx);
  if (NS_FAILED(rv)) {
    return rv;
  }

  nsString elementDesc;
  DescribeElement(element, elementDesc);
  return DispatchOrDelayNodeSink(
      cx, {nsString(str), name, element, elementDesc, nsString(attr)},
      reported);
}

bool ReportedTaintSink(const nsAString& str, const char* name, nsINode* node) {
  bool reported;
  ReportTaintSinkAtNode(str, name, node, &reported);
  return reported;
}

static AutoTaintAttributeWrite* sCurrentAttributeWrite = nullptr;

AutoTaintAttributeWrite::AutoTaintAttributeWrite()
    : mOuter(nullptr),
      mActive(StaticPrefs::tainting_active() && NS_IsMainThread()) {
  if (mActive) {
    mOuter = sCurrentAttributeWrite;
    sCurrentAttributeWrite = this;
  }
}

AutoTaintAttributeWrite::~AutoTaintAttributeWrite() {
  if (mActive) {
    sCurrentAttributeWrite = mOuter;
  }
}

void AutoTaintAttributeWrite::NoteHandlerReported() {
  if (NS_IsMainThread() && sCurrentAttributeWrite) {
    sCurrentAttributeWrite->mHandlerReported = true;
  }
}

// An attacker source, or a canary token that the fallback reports for page
// code. The cheap tests come first: setAttribute is hot.
static void ReportAttributeWrite(Element& aElement, const nsAString& aName,
                                 const nsAString& aStr, const char* aSink) {
  bool attacker =
      aStr.isTainted() && CollectAttackerSourceMask(aStr.Taint()) != 0;
  if (!attacker &&
      !MayHoldCanary(mozilla::Span(aStr.BeginReading(), aStr.Length()))) {
    return;
  }
  JSContext* cx = nsContentUtils::GetCurrentJSContext();
  if (!cx || (!attacker && !JS::IsTaintCanaryPageCaller(cx)) ||
      NS_FAILED(CheckReportable(cx))) {
    return;
  }
  nsTArray<nsString> args;
  args.AppendElement(aName);
  DescribeElement(&aElement, *args.AppendElement());
  // A write sets no reported mark, so the outcome goes unused.
  bool reported;
  DispatchSinkString(cx, aStr, aSink, &args, &reported);
}

void ReportTaintAttributeWrite(Element& aElement, const nsAString& aName,
                               const nsAString& aValue,
                               const AutoTaintAttributeWrite& aWrite) {
  if (!aWrite.IsActive()) {
    return;
  }
  if (StaticPrefs::tainting_sink_element_setAttribute() &&
      !aWrite.HandlerReported()) {
    ReportAttributeWrite(aElement, aName, aValue, "element.setAttribute");
  }
  if (StaticPrefs::tainting_sink_element_setAttribute_name()) {
    ReportAttributeWrite(aElement, aName, aName, "element.setAttribute(name)");
  }
}

// Whether a text holds an attacker's input, or a canary token that the fallback
// reports.
template <typename CharT>
static bool IsInputForSink(const nsTSubstring<CharT>& str) {
  return (str.isTainted() && CollectAttackerSourceMask(str.Taint()) != 0u) ||
         MayHoldCanary(mozilla::Span(str.BeginReading(), str.Length()));
}

// Reports the texts of a body that |aAdd| hands over.
template <typename Add>
static void ReportTextsToSink(const char* aName, const nsAString& aUrl, Add aAdd) {
  JSContext* cx = TaintSinkContext();
  if (!CanReportTaintSink(cx, aName)) {
    return;
  }
  JS::Rooted<JS::Value> url(cx);
  if (!mozilla::dom::ToJSValue(cx, aUrl, &url)) {
    JS_ClearPendingException(cx);
    return;
  }
  JS::Rooted<JSString*> string(cx, url.toString());
  JS::TaintSinkTexts texts(cx, aName, string);
  aAdd(cx, texts);
  texts.report();
}

void ReportTaintSinkBody(FormData& aBody, const char* aName, const nsAString& aUrl) {
  ReportTextsToSink(aName, aUrl, [&](JSContext* cx, JS::TaintSinkTexts& texts) {
    JS::Rooted<JS::Value> value(cx);
    JS::Rooted<JSString*> string(cx);
    auto add = [&](const nsAString& aText) {
      if (!IsInputForSink(aText)) {
        return;
      }
      if (!mozilla::dom::ToJSValue(cx, aText, &value)) {
        JS_ClearPendingException(cx);
        return;
      }
      string = value.toString();
      texts.add(string);
    };
    aBody.ForEach([&](const nsString& aField, const OwningBlobOrDirectoryOrUSVString& aValue) {
      add(aField);
      if (aValue.IsUSVString()) {
        add(aValue.GetAsUSVString());
      }
      return true;
    });
  });
}

void ReportTaintSinkBytes(JSObject* aBytes, const char* aName, const nsAString& aUrl) {
  SafeStringTaint taint;
  {
    JS::AutoCheckCannotGC nogc;
    bool changed;
    taint = JS::GetTaintOfBytes(aBytes, &changed, nogc);
  }
  if (CollectAttackerSourceMask(taint) == 0u) {
    if (JSContext* cx = TaintSinkContext(); cx && isSinkActive(aName)) {
      JS_NoteSinkCoverage(cx, aName, false, false);
    }
    return;
  }
  JS::Rooted<JSObject*> bytes(RootingCx(), aBytes);
  ReportTextsToSink(aName, aUrl, [&](JSContext* cx, JS::TaintSinkTexts& texts) {
    texts.addBytes(bytes, taint);
  });
}

void ReportTaintSinkBody(const URLSearchParams& aBody, const char* aName, const nsAString& aUrl) {
  if (!isSinkActive(aName)) {
    return;
  }
  nsAutoCString params;
  aBody.Serialize(params);
  NS_ConvertUTF8toUTF16 text(params);
  if (IsInputForSink(text)) {
    ReportTaintSink(text, aName, aUrl);
  } else if (JSContext* cx = TaintSinkContext()) {
    JS_NoteSinkCoverage(cx, aName, false, false);
  }
}

bool ReportedTaintSink(const nsAString& str, const char* name) {
  bool reported;
  ReportSinkString(nsContentUtils::GetCurrentJSContext(), str, name,
                   static_cast<const nsAString*>(nullptr), &reported);
  return reported;
}

nsresult ReportTaintSink(const nsAString &str, const char* name)
{
  return ReportTaintSink(TaintSinkContext(), str, name);
}

nsresult ReportTaintSink(const nsACString &str, const char* name)
{
  return ReportTaintSink(TaintSinkContext(), str, name);
}

nsresult ReportTaintSink(JSContext* cx, JS::Handle<JS::Value> aValue, const char* name)
{
  nsresult rv = CheckReportable(cx);
  if (NS_FAILED(rv) || !isSinkActive(name)) {
    return rv;
  }

  JS_ReportTaintSink(cx, aValue, name);

  return NS_OK;
}

bool CanReportTaintSink(JSContext* aCx, const char* aName) {
  return isSinkActive(aName) && NS_SUCCEEDED(CheckReportable(aCx));
}

PostMessageSink::PostMessageSink(JSContext* aCx, const char* aSink,
                                 JS::Handle<JS::Value> aMessage,
                                 const nsAString& aArgument)
    : mArgument(aCx), mArgumentString(aCx) {
  if (!CanReportTaintSink(aCx, aSink)) {
    return;
  }
  if (!mozilla::dom::ToJSValue(aCx, aArgument, &mArgument)) {
    JS_ClearPendingException(aCx);
    return;
  }
  mArgumentString = mArgument.toString();
  mTexts.emplace(aCx, aSink, mArgumentString, aMessage.isString());
}

void PostMessageSink::AddTo(JS::CloneDataPolicy& aPolicy) {
  aPolicy.setTaintSinkTexts(mTexts.ptrOr(nullptr));
}

void PostMessageSink::Report() {
  if (mTexts) {
    mTexts->report();
  }
}

bool IsTaintSourceActive(const char* aName) { return isSourceActive(aName); }

bool IsAttackerTaintSource(const char* aName) {
  return aName && AttackerSourceBit(std::string_view(aName)) != 0u;
}

void CollectAttackerSources(const StringTaint& aTaint,
                            nsTArray<nsCString>& aSources) {
  for (const TaintRange& range : aTaint) {
    for (TaintNode& node : range.flow()) {
      const TaintOperation& op = node.operation();
      if (!op.isSource() || !IsAttackerTaintSource(op.name())) {
        continue;
      }
      nsDependentCString name(op.name());
      if (!aSources.Contains(name)) {
        aSources.AppendElement(name);
      }
    }
  }
}

bool IsTaintSinkActive(const char* aName) { return isSinkActive(aName); }

static nsAtom* TaintReportedProperty() {
  static StaticRefPtr<nsAtom> sProperty;
  if (!sProperty) {
    sProperty = NS_Atomize(u"foxhoundTaintReported"_ns);
    ClearOnShutdown(&sProperty);
  }
  return sProperty;
}

static uint32_t sParserAttrSinkSuppression = 0;

AutoDelayAttrSinks::AutoDelayAttrSinks() : mOuter(sDelayedAttrSinks) {
  MOZ_ASSERT(NS_IsMainThread());
  sDelayedAttrSinks = this;
}

AutoDelayAttrSinks::~AutoDelayAttrSinks() {
  sDelayedAttrSinks = mOuter;
  JSContext* cx = nsContentUtils::GetCurrentJSContext();
  for (const Report& report : mReports) {
    bool reported = false;
    if (NS_SUCCEEDED(CheckReportable(cx))) {
      DispatchNodeSink(cx, report, &reported);
    }
  }
}

AutoSuppressParserAttrSinks::AutoSuppressParserAttrSinks(bool aActive)
    : mActive(aActive) {
  MOZ_ASSERT(NS_IsMainThread());
  if (mActive) {
    sParserAttrSinkSuppression++;
  }
}

AutoSuppressParserAttrSinks::~AutoSuppressParserAttrSinks() {
  if (mActive) {
    sParserAttrSinkSuppression--;
  }
}

bool ParserAttrSinksSuppressed() {
  return sParserAttrSinkSuppression > 0 && NS_IsMainThread();
}

void MarkTaintReported(nsINode& aNode) {
  MOZ_ASSERT(NS_IsMainThread());
  if (aNode.OwnerDoc()->IsLoadedAsData()) {
    return;
  }
  aNode.SetProperty(TaintReportedProperty(), reinterpret_cast<void*>(true),
                    nullptr, true);
}

void ClearTaintReported(nsINode& aNode) {
  if (aNode.HasProperties()) {
    aNode.RemoveProperty(TaintReportedProperty());
  }
}

bool IsTaintReported(const nsINode& aNode) {
  return aNode.HasProperties() && aNode.GetProperty(TaintReportedProperty());
}

// Attributes through which an inserted element can run code or load a
// resource, plus id and name, which can clobber DOM properties. Event handler
// attributes are matched by their "on" prefix. taint/README.md lists the same.
static constexpr nsStaticAtom* kRunOrLoadAttributes[] = {
    nsGkAtoms::action,   nsGkAtoms::background, nsGkAtoms::cite,
    nsGkAtoms::codebase, nsGkAtoms::data,       nsGkAtoms::formaction,
    nsGkAtoms::href,     nsGkAtoms::id,         nsGkAtoms::imagesrcset,
    nsGkAtoms::manifest, nsGkAtoms::name,       nsGkAtoms::ping,
    nsGkAtoms::poster,   nsGkAtoms::src,        nsGkAtoms::srcdoc,
    nsGkAtoms::srcset,   nsGkAtoms::style};
static constexpr nsStaticAtom* kMetaAttributes[] = {nsGkAtoms::content,
                                                    nsGkAtoms::httpEquiv};
static constexpr nsStaticAtom* kSVGAnimationAttributes[] = {
    nsGkAtoms::attributeName, nsGkAtoms::begin, nsGkAtoms::by,
    nsGkAtoms::from,          nsGkAtoms::to,    nsGkAtoms::values};

template <size_t N>
static bool IsOneOf(const nsAtom* aAtom, nsStaticAtom* const (&aAtoms)[N]) {
  return std::find(std::begin(aAtoms), std::end(aAtoms), aAtom) !=
         std::end(aAtoms);
}

static bool IsRunOrLoadAttribute(const Element& aElement, const nsAtom* aName) {
  return StringBeginsWith(nsDependentAtomString(aName), u"on"_ns) ||
         IsOneOf(aName, kRunOrLoadAttributes) ||
         (aElement.IsHTMLElement(nsGkAtoms::meta) &&
          IsOneOf(aName, kMetaAttributes)) ||
         (aElement.IsSVGElement() && IsOneOf(aName, kSVGAnimationAttributes));
}

// Atoms and parsed values keep their taint in the nsAttrValue, strings in their
// StringBuffer. A style set through CSSOM has neither and is not serialized.
static bool IsAttrValueTainted(const nsAttrValue& aValue) {
  if (HasSinkTaint(aValue.GetAtomTaint())) {
    return true;
  }
  mozilla::StringBuffer* buffer = aValue.GetStoredStringBuffer();
  return buffer && buffer->isTainted() && HasSinkTaint(buffer->Taint());
}

void ClearTaintReportedForAttribute(Element& aElement, const nsAtom* aName) {
  if (aElement.HasProperties() && IsRunOrLoadAttribute(aElement, aName)) {
    ClearTaintReported(aElement);
  }
}

// A value kept as a string or an atom, read without serializing it.
static bool AttrValueMayHoldCanary(const nsAttrValue& aValue) {
  if (mozilla::StringBuffer* buffer = aValue.GetStoredStringBuffer()) {
    return MayHoldCanary(
        mozilla::Span(static_cast<const char16_t*>(buffer->Data()),
                      buffer->StorageSize() / sizeof(char16_t) - 1));
  }
  if (aValue.Type() == nsAttrValue::eAtom) {
    nsAtom* atom = aValue.GetAtomValue();
    return MayHoldCanary(
        mozilla::Span(atom->GetUTF16String(), atom->GetLength()));
  }
  return false;
}

static bool HasRunOrLoadAttributeTaint(const Element& aElement,
                                       const nsAString& aExcept) {
  for (uint32_t i = 0, count = aElement.GetAttrCount(); i < count; ++i) {
    BorrowedAttrInfo attr = aElement.GetAttrInfoAt(i);
    // Nearly every value is plain, and this runs at each insertion.
    if ((IsAttrValueTainted(*attr.mValue) ||
         AttrValueMayHoldCanary(*attr.mValue)) &&
        IsRunOrLoadAttribute(aElement, attr.mName->LocalName()) &&
        !attr.mName->LocalName()->Equals(aExcept)) {
      return true;
    }
  }
  return false;
}

bool HasRunOrLoadAttributeTaint(const Element& aElement) {
  return HasRunOrLoadAttributeTaint(aElement, EmptyString());
}

static bool IsScriptOrStyle(const nsINode* aNode) {
  return aNode &&
         (aNode->IsAnyOfHTMLElements(nsGkAtoms::script, nsGkAtoms::style) ||
          aNode->IsAnyOfSVGElements(nsGkAtoms::script, nsGkAtoms::style));
}

static bool HoldsTaintInText(const nsINode& aNode) {
  const CharacterDataBuffer* text = aNode.AsContent()->GetCharacterDataBuffer();
  if (text->isTainted() && HasSinkTaint(text->Taint())) {
    return true;
  }
  return text->Is2b()
             ? MayHoldCanary(mozilla::Span(text->Get2b(), text->GetLength()))
             : MayHoldCanary(mozilla::Span(text->Get1b(), text->GetLength()));
}

// Whether aNode itself holds tainted data, or a canary token the canary
// fallback reports, where it can run code or load something: a run-or-load
// attribute, or its text inside a script or style.
static bool HoldsRunOrLoadTaint(const nsINode& aNode) {
  if (const Element* element = Element::FromNode(aNode)) {
    return HasRunOrLoadAttributeTaint(*element);
  }
  return aNode.IsText() && IsScriptOrStyle(aNode.GetParentNode()) &&
         HoldsTaintInText(aNode);
}

// AttrValueMayHoldCanary also for a value that is kept as a list, such as a
// class. It writes the value, so it is for markup that has something to tell.
static bool WrittenAttrValueMayHoldCanary(const nsAttrValue& aValue) {
  if (!CanaryFallbackActive()) {
    return false;
  }
  nsAutoString value;
  aValue.ToString(value);
  return MayHoldCanary(mozilla::Span(value.BeginReading(), value.Length()));
}

bool HoldsUnreportedTaint(nsINode& aRoot) {
  for (nsINode* node = &aRoot; node; node = node->GetNextNode(&aRoot)) {
    const bool isReported = IsTaintReported(*node);
    if (const Element* element = Element::FromNode(node)) {
      for (uint32_t i = 0, count = element->GetAttrCount(); i < count; ++i) {
        const BorrowedAttrInfo attr = element->GetAttrInfoAt(i);
        if ((IsAttrValueTainted(*attr.mValue) ||
             WrittenAttrValueMayHoldCanary(*attr.mValue)) &&
            !(isReported &&
              IsRunOrLoadAttribute(*element, attr.mName->LocalName()))) {
          return true;
        }
      }
      // The markup shows what a template holds.
      if (auto* holder = HTMLTemplateElement::FromNode(node);
          holder && HoldsUnreportedTaint(*holder->Content())) {
        return true;
      }
    } else if (node->IsCharacterData() && HoldsTaintInText(*node) &&
               !(isReported && IsScriptOrStyle(node->GetParentNode()))) {
      return true;
    }
  }
  return false;
}

// Visits aRoot and its descendants, including the content of shadow roots,
// until aVisit returns true.
template <typename Visitor>
static bool VisitShadowIncludingTree(nsINode& aRoot, Visitor aVisit) {
  for (nsINode* node = &aRoot; node; node = node->GetNextNode(&aRoot)) {
    if (aVisit(*node)) {
      return true;
    }
    Element* element = Element::FromNode(node);
    if (ShadowRoot* shadow = element ? element->GetShadowRoot() : nullptr) {
      if (VisitShadowIncludingTree(*shadow, aVisit)) {
        return true;
      }
    }
  }
  return false;
}

// FindUnreportedRunOrLoadTaint for the tree of aRoot and the shadow trees
// below it, listing nodes of aRoot's tree only if it is a shadow root. The
// tree is walked in tree order, so a node inside a node listed from the same
// tree lies inside the last one listed from it.
static bool FindUnreportedRunOrLoadTaintIn(
    nsINode& aRoot, bool aIsShadowRoot,
    nsTArray<nsCOMPtr<nsINode>>& aInShadowRoots) {
  bool found = false;
  nsINode* lastListed = nullptr;
  for (nsINode* node = &aRoot; node; node = node->GetNextNode(&aRoot)) {
    if (!IsTaintReported(*node) && HoldsRunOrLoadTaint(*node)) {
      found = true;
      if (aIsShadowRoot &&
          !(lastListed && node->IsInclusiveDescendantOf(lastListed))) {
        aInShadowRoots.AppendElement(node);
        lastListed = node;
      }
    }
    Element* element = Element::FromNode(node);
    if (ShadowRoot* shadow = element ? element->GetShadowRoot() : nullptr) {
      found |= FindUnreportedRunOrLoadTaintIn(*shadow, true, aInShadowRoots);
    }
  }
  return found;
}

bool FindUnreportedRunOrLoadTaint(nsINode& aRoot,
                                  nsTArray<nsCOMPtr<nsINode>>& aInShadowRoots) {
  return FindUnreportedRunOrLoadTaintIn(aRoot, false, aInShadowRoots);
}

void FindUnreportedTaintInShadowRoots(
    nsINode& aRoot, nsTArray<nsCOMPtr<nsINode>>& aInShadowRoots) {
  // A document knows the shadow roots in it, and most have none.
  if (aRoot.IsInComposedDoc() &&
      aRoot.OwnerDoc()->ComposedShadowRoots().IsEmpty()) {
    return;
  }
  for (nsINode* node = &aRoot; node; node = node->GetNextNode(&aRoot)) {
    if (ShadowRoot* shadow = node->GetShadowRoot()) {
      FindUnreportedRunOrLoadTaintIn(*shadow, true, aInShadowRoots);
    }
  }
}

void CollectRunOrLoadTaint(nsINode& aRoot,
                           nsTArray<nsCOMPtr<nsINode>>& aNodes) {
  VisitShadowIncludingTree(aRoot, [&](nsINode& aNode) {
    if (HoldsRunOrLoadTaint(aNode)) {
      aNodes.AppendElement(&aNode);
    }
    return false;
  });
}

void MarkRunOrLoadTaintReported(nsINode& aRoot) {
  if (aRoot.OwnerDoc()->IsLoadedAsData()) {
    return;
  }
  VisitShadowIncludingTree(aRoot, [](nsINode& aNode) {
    if (HoldsRunOrLoadTaint(aNode)) {
      MarkTaintReported(aNode);
    }
    return false;
  });
}

void MarkParsedTaintReported(nsINode& aParent) {
  for (nsIContent* child = aParent.GetFirstChild(); child;
       child = child->GetNextSibling()) {
    MarkRunOrLoadTaintReported(*child);
  }
}

void ReportStyleSheetSink(const nsACString& aText, const char* aName) {
  if (!aText.isTainted() || IsInputForSink(aText)) {
    ReportTaintSink(aText, aName);
  }
}

void ReportStyleTextSink(nsINode& aNode, const nsAString& aText) {
  nsINode* written = aNode.IsText() ? aNode.GetParentNode() : &aNode;
  if (!written ||
      !(written->IsHTMLElement(nsGkAtoms::style) ||
        written->IsSVGElement(nsGkAtoms::style)) ||
      !written->IsInComposedDoc() || !IsInputForSink(aText)) {
    return;
  }
  // The report runs code of the page.
  const nsCOMPtr<nsINode> node = &aNode;
  const nsCOMPtr<nsINode> style = written;
  if (!ReportedTaintSink(aText, "style.textContent", style)) {
    return;
  }
  // The attributes of the style are not in the report.
  if (node->IsText()) {
    MarkRunOrLoadTaintReported(*node);
  } else {
    MarkParsedTaintReported(*style);
  }
}

namespace {
// More names than the callers of NoteEmptyLocationSearchRead have.
constexpr size_t kMaxEmptyLocationReads = 8;
// Compared, never dereferenced.
const void* sEmptyLocationSearchGlobal = nullptr;
// Static names, each once, in the order of the reads. Nothing tells of which
// of them an empty string came, as when a router keeps the parts of the
// address together.
const char* sEmptyLocationSearchSources[kMaxEmptyLocationReads] = {};
size_t sEmptyLocationSearchCount = 0;
size_t sEmptyLocationSearchTaken = 0;
}  // namespace

void NoteEmptyLocationSearchRead(nsISupports* aGlobal, const char* aSource) {
  if (!NS_IsMainThread()) {
    return;
  }
  nsCOMPtr<nsISupports> canonical = do_QueryInterface(aGlobal);
  if (sEmptyLocationSearchGlobal != canonical.get()) {
    sEmptyLocationSearchGlobal = canonical.get();
    sEmptyLocationSearchCount = sEmptyLocationSearchTaken = 0;
  }
  for (size_t i = 0; i < sEmptyLocationSearchCount; i++) {
    if (strcmp(sEmptyLocationSearchSources[i], aSource) == 0) {
      return;
    }
  }
  if (sEmptyLocationSearchCount < kMaxEmptyLocationReads) {
    sEmptyLocationSearchSources[sEmptyLocationSearchCount++] = aSource;
  }
}

const char* TakeEmptyLocationSearchRead(nsISupports* aGlobal) {
  if (!NS_IsMainThread() || !aGlobal) {
    return nullptr;
  }
  nsCOMPtr<nsISupports> canonical = do_QueryInterface(aGlobal);
  if (sEmptyLocationSearchGlobal != canonical.get()) {
    return nullptr;
  }
  if (sEmptyLocationSearchTaken == sEmptyLocationSearchCount) {
    sEmptyLocationSearchGlobal = nullptr;
    return nullptr;
  }
  return sEmptyLocationSearchSources[sEmptyLocationSearchTaken++];
}

using FoxhoundSinkCoverageHook = void (*)(JSContext* cx, const char* sink,
                                          const char* filename, uint32_t line,
                                          uint32_t column, bool tainted,
                                          bool attacker);
JS_PUBLIC_API void JS_SetSinkCoverageHook(FoxhoundSinkCoverageHook hook);

namespace {

constexpr size_t kMaxRecordNotifyKeys = 200000;

StaticMutex sRecordNotifyMutex;
MOZ_RUNINIT std::unordered_set<std::string> sRecordNotifySeen
    MOZ_GUARDED_BY(sRecordNotifyMutex);
constinit nsTArray<nsCString> sRecordNotifyPending
    MOZ_GUARDED_BY(sRecordNotifyMutex);
bool sRecordNotifyScheduled MOZ_GUARDED_BY(sRecordNotifyMutex) = false;

void AppendJsonString(nsACString& aOut, const char* aIn) {
  aOut.Append('"');
  for (const unsigned char* p = reinterpret_cast<const unsigned char*>(aIn);
       *p; ++p) {
    if (*p == '"' || *p == '\\') {
      aOut.Append('\\');
      aOut.Append(char(*p));
    } else if (*p < 0x20) {
      aOut.AppendPrintf("\\u%04x", unsigned(*p));
    } else {
      aOut.Append(char(*p));
    }
  }
  aOut.Append('"');
}

void FlushRecordNotify() {
  nsTArray<nsCString> records;
  {
    StaticMutexAutoLock lock(sRecordNotifyMutex);
    records = std::move(sRecordNotifyPending);
    sRecordNotifyPending.Clear();
    sRecordNotifyScheduled = false;
  }
  nsCOMPtr<nsIObserverService> obs = services::GetObserverService();
  if (!obs || records.IsEmpty()) {
    return;
  }
  nsAutoCString json("[");
  for (size_t i = 0; i < records.Length(); ++i) {
    if (i) {
      json.Append(',');
    }
    json.Append(records[i]);
  }
  json.Append(']');
  obs->NotifyObservers(nullptr, "foxhound-record",
                       NS_ConvertUTF8toUTF16(json).get());
}

// Runs inside the sink, on a main or a worker thread, so it only queues the
// record. Observers hear of it from a main thread task.
void SinkCoverageNotifyHook(JSContext* aCx, const char* aSink,
                            const char* aFilename, uint32_t aLine,
                            uint32_t aColumn, bool aTainted, bool aAttacker) {
  uint64_t windowId = 0;
  if (NS_IsMainThread()) {
    if (nsGlobalWindowInner* window = xpc::CurrentWindowOrNull(aCx)) {
      windowId = window->WindowID();
    }
  }
  std::string key(aSink);
  key += '|';
  key += aFilename;
  key += '|';
  key += std::to_string(aLine);
  key += ':';
  key += std::to_string(aColumn);
  key += aTainted ? "|1" : "|0";
  key += aAttacker ? "1|" : "0|";
  key += std::to_string(windowId);

  // The fields of a line of sm-sinks-<pid>.jsonl, and the window.
  nsCString record(
      "{\"kind\":\"sink_reach\",\"engine\":\"spidermonkey\",\"sink\":");
  AppendJsonString(record, aSink);
  record.AppendLiteral(",\"siteUrl\":");
  AppendJsonString(record, aFilename);
  record.AppendPrintf(
      ",\"line\":%u,\"col\":%u,\"tainted\":%s,\"attacker\":%s,\"worker\":%s,"
      "\"windowId\":\"%" PRIu64 "\"}",
      aLine, aColumn, aTainted ? "true" : "false",
      aAttacker ? "true" : "false", NS_IsMainThread() ? "false" : "true",
      windowId);
  QueueFoxhoundRecord(std::move(key), std::move(record));
}

void RecordNotifyPrefChanged(const char* aPref, void* aClosure) {
  {
    StaticMutexAutoLock lock(sRecordNotifyMutex);
    sRecordNotifySeen.clear();
  }
  JS_SetSinkCoverageHook(FoxhoundRecordNotifyEnabled() ? SinkCoverageNotifyHook
                                                       : nullptr);
}

}  // namespace

bool FoxhoundRecordNotifyEnabled() {
  return StaticPrefs::tainting_record_notify_enabled();
}

void QueueFoxhoundRecord(std::string&& aDedupKey, nsCString&& aJson) {
  StaticMutexAutoLock lock(sRecordNotifyMutex);
  if (sRecordNotifySeen.size() >= kMaxRecordNotifyKeys ||
      !sRecordNotifySeen.insert(std::move(aDedupKey)).second) {
    return;
  }
  sRecordNotifyPending.AppendElement(std::move(aJson));
  if (!sRecordNotifyScheduled) {
    sRecordNotifyScheduled = NS_SUCCEEDED(NS_DispatchToMainThread(
        NS_NewRunnableFunction("FoxhoundRecordNotify",
                               [] { FlushRecordNotify(); })));
  }
}

void InitFoxhoundRecordNotify() {
  Preferences::RegisterPrefixCallbackAndCall(RecordNotifyPrefChanged,
                                             "tainting.record_notify."_ns);
}
