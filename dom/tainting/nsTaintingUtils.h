/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
/*
 * Modifications Copyright SAP SE. 2019-2021.  All rights reserved.
 */

#ifndef nsTaintingUtils_h__
#define nsTaintingUtils_h__

#include <initializer_list>
#include <string>

#include "mozilla/dom/DOMString.h"
#include "mozilla/dom/Element.h"
#include "nsINode.h"
#include "nsIPrincipal.h"
#include "nsIURI.h"
#include "nsString.h"

#include "jsapi.h"
#include "mozilla/EnumSet.h"
#include "mozilla/FunctionRef.h"
#include "mozilla/Maybe.h"
#include "mozilla/StaticPrefs_tainting.h"

namespace JS {
class CloneDataPolicy;
}  // namespace JS

namespace mozilla::dom {
class FormData;
class TrustedScriptURLOrUSVString;
class URLSearchParams;
}  // namespace mozilla::dom


// Get a taint operation
TaintOperation GetTaintOperation(const char* name);

TaintLocation GetTaintLocation();

// The place of what the browser does by itself, as the read of an answer: that
// of the code that asked for it.
class MOZ_RAII AutoPlaceOfRequest final {
 public:
  AutoPlaceOfRequest(JSContext* cx, const TaintLocation& location);
  ~AutoPlaceOfRequest();

 private:
  JSContext* const mCx;
};

// Extend the taintflow. |lengthBefore| is how long the text was that the
// operation worked on, as the page counts, or 0 when it was not one text.
nsresult MarkTaintOperation(nsAString &str, const char* name, uint32_t lengthBefore = 0);
nsresult MarkTaintOperation(nsAString &str, const char* name, const nsINode* node);
nsresult MarkTaintOperation(nsACString &str, const char* name, uint32_t lengthBefore = 0);
nsresult MarkTaintOperation(nsACString &str, const char* name, const nsACString &arg, uint32_t lengthBefore = 0);
nsresult MarkTaintOperation(nsAString &str, const char* name, const nsTArray<nsString> &arg);
nsresult MarkTaintOperation(nsACString &str, const char* name, const nsTArray<nsString> &arg);
nsresult MarkTaintOperation(nsCString &str, const char* name, const nsTArray<nsCString> &arg);

// Gives the newest step of each range the place of the running code, if it is
// one of |names|. For text that is kept with its step and read at other places.
void MoveTaintOperationHere(nsACString &str, std::initializer_list<const char*> names);

// Foxhound: Add taint source information to a string
nsresult MarkTaintSource(nsAString &str, const char* name);
nsresult MarkTaintSource(nsACString &str, const char* name);

// Foxhound: whether the same inputs are at the same places of two equal texts.
// |aIgnoredSources| are bits of kValidAttackerSourceMask that count for none. A
// write of an equal text takes the taint over only when they are not, so that a
// text that is written again and again keeps one flow, which does not grow.
bool HaveSameInputs(const StringTaint& aOne, const StringTaint& aOther,
                    uint32_t aIgnoredSources = 0);

// Foxhound: Add taint source information to the address of a page, which is
// the text of uri. Who makes a link to a page chooses its path, query and
// fragment, but not its origin. So the origin of page at the start of the
// address gets the source location.origin, which no attacker fills. The whole
// address gets the source name when it does not begin with that origin, such
// as a blob: or data: address and one with a user name, and when an attacker
// source has already marked the origin.
nsresult MarkTaintSourceAddress(nsAString &str, const char* name, nsIURI* uri, nsIPrincipal* page);
nsresult MarkTaintSourceAddress(nsACString &str, const char* name, nsIURI* uri, nsIPrincipal* page);
// The same for a caller that knows the length of the origin, or 0.
nsresult MarkTaintSourceAddress(nsAString &str, const char* name, uint32_t originLength);

// Foxhound: gives |str|, the address of |document|, the taint of location.href when
// it is that of the page too.
void MarkAddressOfPage(nsAString& str, const mozilla::dom::Document& document);

// Foxhound: the base for an element or a request of |document| to resolve
// |reference| against, which is |base| or a copy with taint. A fragment and an
// empty reference give the whole address of the page, so that has the taint of
// location.href then. Any other reference takes at most the directory of it.
already_AddRefed<nsIURI> BaseForReference(nsIURI* base, const nsAString& reference, const mozilla::dom::Document& document);

// Foxhound: Add taint source information to a string
nsresult MarkTaintSource(nsAString &str, const char* name, const nsAString &arg);

nsresult MarkTaintSource(nsAString &str, const char* name, const nsTArray<nsString> &arg);

nsresult MarkTaintSourceElement(nsAString &str, const char* name, const nsINode* node);

// Foxhound: Add taint source information to a string
nsresult MarkTaintSource(mozilla::dom::DOMString &str, const char* name);

// Foxhound: Add taint source information to a string
nsresult MarkTaintSource(mozilla::dom::DOMString &str, const char* name, const nsAString &arg);

nsresult MarkTaintSource(mozilla::dom::DOMString &str, const char* name, const nsTArray<nsString> &arg);

nsresult MarkTaintSourceElement(mozilla::dom::DOMString &str, const char* name, const nsINode* node);

// Foxhound: the value of a control that the page reads, with the flow by which
// it has found the element, as MarkTaintSourceAttribute for an attribute. What
// the browser fetches for itself has no source, else one read tells several.
void MarkTaintSourceValue(nsAString& aValue, const char* aName,
                          const mozilla::dom::Element& aElement);

// Foxhound: Add taint source information to a string
nsresult MarkTaintSourceAttribute(nsAString &str, const char* name, const mozilla::dom::Element* node,
                                  const nsAString &attr);

nsresult MarkTaintSourceAttribute(mozilla::dom::DOMString &str, const char* name, const mozilla::dom::Element* node,
                                  const nsAString &attr);

nsresult MarkTaintSource(JSContext* aCx, JS::MutableHandle<JS::Value> aValue, const char* name);

// Returns the number of the step that all texts of the value share, or 0 when
// the source is off.
uint32_t MarkTaintSource(JSContext* aCx, JS::MutableHandle<JS::Value> aValue, const char* name, const nsAString &arg);

// For a value that a script made and still has: its bytes get no taint.
uint32_t MarkTaintSourceWithoutBytes(JSContext* aCx, JS::MutableHandle<JS::Value> aValue, const char* name, const nsAString &arg);

nsresult MarkTaintSource(TaintFlow &flow, const char* name, const nsAString &arg);

nsresult MarkTaintSource(TaintFlow &flow, const char* name, const nsTArray<nsString> &arg);

// Foxhound: Report taint flows into DOM related sinks.
nsresult ReportTaintSink(JSContext *cx, const nsAString &str, const char* name);

// Foxhound: Report taint flows into DOM related sinks.
nsresult ReportTaintSink(const nsAString &str, const char* name);

// Foxhound: For the sinks that report an attribute value while it is set,
// such as a.href, also marks the element as reported (see MarkTaintReported)
// if no other attribute of it carries run-or-load taint.
nsresult ReportTaintSink(const nsAString &str, const char* name, nsINode* node);

// Foxhound: the address of a script that a page has run, as the page gave it.
void ReportTaintSink(const mozilla::dom::TrustedScriptURLOrUSVString& aURL,
                     const char* aName);

// Foxhound: ReportTaintSink for the text of a style sheet, of which only inputs
// of an attacker and canary tokens are reported. Libraries write their rules by
// the thousand, and a text of a server is what most of them are made of.
void ReportStyleSheetSink(const nsACString& aText, const char* aName);

// Foxhound: the same for a text that was written into aNode, a style element or
// a text in one, which has to be in a document. Into others it goes without a
// report, since the insertion of the element reports its text.
void ReportStyleTextSink(nsINode& aNode, const nsAString& aText);

// Foxhound: ReportTaintSink for the value of the attribute attr of element.
// The sink operation's arguments are the element's description and attr.
// *aReported, if given, tells whether a report went out.
nsresult ReportTaintSinkAttribute(const nsAString& str, const char* name,
                                  mozilla::dom::Element* element,
                                  const nsAString& attr,
                                  bool* aReported = nullptr);

// Foxhound: ReportTaintSink for the body of a request that holds several texts.
// Of a form it reports what JS::TaintSinkTexts does. The parameters are one text,
// as they are sent.
void ReportTaintSinkBody(mozilla::dom::FormData& aBody, const char* aName, const nsAString& aUrl);
void ReportTaintSinkBody(const mozilla::dom::URLSearchParams& aBody, const char* aName, const nsAString& aUrl);
// The same for a buffer or a view, whose bytes are reported when they are a text
// with an attacker's input.
void ReportTaintSinkBytes(JSObject* aBytes, const char* aName, const nsAString& aUrl);

// Foxhound: ReportTaintSink, returning whether a report went out.
bool ReportedTaintSink(const nsAString& str, const char* name, nsINode* node);
bool ReportedTaintSink(const nsAString& str, const char* name);

// Foxhound: whether a sink must look at aStr: it is tainted, or it may hold a
// Foxtrot canary token that the canary fallback reports (taint/docs/Sinks.md).
bool NeedsTaintSinkCheck(const nsAString& aStr);
bool NeedsTaintSinkCheck(const nsACString& aStr);

// Foxhound: tainting.active and tainting.source.canary, on the main thread.
bool CanaryFallbackActive();

// Foxhound: an attribute write a page makes through setAttribute,
// setAttributeNS, an Attr node or setAttributeNode, for the
// element.setAttribute sinks. The eventHandler report of the write marks the
// innermost one, so that the write does not report its value again. Writes
// nest when a report listener or a Trusted Types policy writes.
class MOZ_RAII AutoTaintAttributeWrite final {
 public:
  AutoTaintAttributeWrite();
  ~AutoTaintAttributeWrite();
  AutoTaintAttributeWrite(const AutoTaintAttributeWrite&) = delete;
  AutoTaintAttributeWrite& operator=(const AutoTaintAttributeWrite&) = delete;

  bool IsActive() const { return mActive; }
  bool HandlerReported() const { return mHandlerReported; }

  static void NoteHandlerReported();

 private:
  AutoTaintAttributeWrite* mOuter;
  bool mActive;
  bool mHandlerReported = false;
};

// Foxhound: reports a successful attribute write as element.setAttribute
// (the value, unless eventHandler reported it) and element.setAttribute(name)
// when the value or the name carries an attacker source or a canary token.
// The sink operation's arguments are aName, as the page passed it, and the
// element's description.
void ReportTaintAttributeWrite(mozilla::dom::Element& aElement,
                               const nsAString& aName, const nsAString& aValue,
                               const AutoTaintAttributeWrite& aWrite);

nsresult ReportTaintSink(const nsACString &str, const char* name);

nsresult ReportTaintSink(JSContext *cx, const nsAString &str, const char* name, const nsAString &arg);

nsresult ReportTaintSink(JSContext *cx, const nsACString &str, const char* name, const nsAString &arg);

nsresult ReportTaintSink(const nsAString &str, const char* name, const nsAString &arg);

nsresult ReportTaintSink(const nsACString &str, const char* name, const nsAString &arg);

// Foxhound: the same for the value of a header, whose bytes are Latin-1. Those
// above read theirs as UTF-8, and report nothing when they are none.
nsresult ReportTaintSinkHeader(const nsACString& aValue, const char* aName,
                               const nsAString& aArg);

nsresult ReportTaintSink(JSContext* cx, JS::Handle<JS::Value> aValue, const char* name);

// Foxhound: whether a report of the sink can go out now.
bool CanReportTaintSink(JSContext* aCx, const char* aName);

// Foxhound: a sink that sends a message, to a window of this process or of
// another one, to a port or to a channel. The texts are known once the message
// was written with the policy that AddTo() gets, with what its getters gave and
// without what is not sent. Report() comes after that, and does not come for a
// message that is not sent. The step of the sink has |aArgument|.
class MOZ_RAII PostMessageSink final {
 public:
  PostMessageSink(JSContext* aCx, const char* aSink,
                  JS::Handle<JS::Value> aMessage, const nsAString& aArgument);
  void AddTo(JS::CloneDataPolicy& aPolicy);
  void Report();

 private:
  // |mTexts| has roots too and ends first.
  JS::Rooted<JS::Value> mArgument;
  JS::Rooted<JSString*> mArgumentString;
  mozilla::Maybe<JS::TaintSinkTexts> mTexts;
};

// Foxhound: who wrote the texts of a node: the server, in the document as it
// came, or the page, which is its scripts, innerHTML, document.write() and who
// types into it.
enum class TextWriter : uint8_t { Server, Page };
using TextWriters = mozilla::EnumSet<TextWriter>;

// The texts that a read gives: those in a node, in its markup also the comments
// and what is in a template, or others too, whose writers are not looked for.
enum class TextsOf : uint8_t { Node, Markup, Unknown };

// Empty when there is no text or it is not known.
TextWriters WritersOfText(const nsINode& aNode, TextsOf aTexts);

// Foxhound: the source element.text of what a page reads out of its document,
// for all characters that have no mark. Its arguments are the element, |aRead|
// and the writers, if they are known. The text of a script that runs gets none.
void MarkTextOfDocument(StringTaint& aTaint, uint32_t aLength,
                        const nsINode& aNode, const char* aRead,
                        const mozilla::FunctionRef<TextWriters()>& aWriters);
void MarkTextOfDocument(StringTaint& aTaint, uint32_t aLength,
                        const nsINode& aNode, const char* aRead,
                        TextsOf aTexts);

// Without the preference a read pays for the look at it alone: a writer here
// would cost each caller a frame.
template <typename Str>
inline void MarkTextOfNode(Str& aText, const nsINode& aNode, const char* aRead,
                           TextsOf aTexts = TextsOf::Node) {
  if (nsINode::IsTextOfDocumentSource()) {
    MarkTextOfDocument(aText.Taint(), aText.Length(), aNode, aRead, aTexts);
  }
}

// Foxhound: Whether tainting and the source called aName are enabled for the
// calling script. Privileged script is no source while
// tainting.skipChromeSources is set.
bool IsTaintSourceActive(const char* aName);

// Foxhound: Whether tainting and the sink called aName are enabled.
bool IsTaintSinkActive(const char* aName);

// Foxhound: Whether aName is a source an attacker fills, see kAttackerSources.
bool IsAttackerTaintSource(const char* aName);

// Foxhound: Appends to aSources, each once, the attacker sources of aTaint's
// flows.
void CollectAttackerSources(const StringTaint& aTaint,
                            nsTArray<nsCString>& aSources);

// Foxhound: Run-or-load taint is tainted data in an attribute that runs code,
// loads a resource or names an element (see kRunOrLoadAttributes), or in the
// text of a script or style element. The insertion sinks report it once per
// node: a reported node is marked, and changing its attributes or its text
// clears the mark. Nodes in documents loaded as data are never marked.
void MarkTaintReported(nsINode& aNode);
bool IsTaintReported(const nsINode& aNode);
// Whether a run-or-load attribute of aElement carries taint, or a canary
// token the canary fallback reports.
bool HasRunOrLoadAttributeTaint(const mozilla::dom::Element& aElement);

// Foxhound: while one lives, attributes that a parser sets report no sink:
// those that the network HTML parse sets with Wave 4 reflection taint
// (dom/tainting/InputReflection.h), all of XML, and the one of a link that an
// editor makes and throws away.
class MOZ_RAII AutoSuppressParserAttrSinks final {
 public:
  explicit AutoSuppressParserAttrSinks(bool aActive);
  ~AutoSuppressParserAttrSinks();

 private:
  bool mActive;
};
bool ParserAttrSinksSuppressed();

// Foxhound: while one lives, the sinks of attributes keep their reports. It
// makes them when it goes, in their order. This is for code that sets
// attributes while it holds what a listener of a report could change, such as a
// transformation, so construct it before that. It takes the reports of the
// whole process, so never keep one while events are processed: the scripts of
// other pages would run, and their reports would be dropped, since no script
// runs when it goes.
class MOZ_RAII AutoDelayAttrSinks final {
 public:
  AutoDelayAttrSinks();
  ~AutoDelayAttrSinks();

  struct Report {
    nsString mText;
    const char* mName;
    nsCOMPtr<nsINode> mNode;
    // Made with the report, since the path of an element that is in a finished
    // tree counts its siblings.
    nsString mDescription;
    // Void for a sink that is named after its attribute.
    nsString mAttribute;
  };
  void Add(Report&& aReport) { mReports.AppendElement(std::move(aReport)); }

 private:
  AutoDelayAttrSinks* const mOuter;
  nsTArray<Report> mReports;
};
void ClearTaintReported(nsINode& aNode);

// Foxhound: ClearTaintReported, for an element whose attribute aName is about
// to change. Attributes outside the run-or-load list keep the mark.
void ClearTaintReportedForAttribute(mozilla::dom::Element& aElement,
                                    const nsAtom* aName);

// Foxhound: whether the markup of aRoot holds taint, or a canary token that the
// fallback reports, that no sink has reported: anything but the run-or-load
// data of nodes that are marked as reported.
bool HoldsUnreportedTaint(nsINode& aRoot);

// Foxhound: Whether aRoot's tree, shadow trees included, holds run-or-load
// taint that is not marked as reported. Appends to aInShadowRoots the
// outermost nodes with such taint that lie in a shadow root, which the markup
// of aRoot does not contain.
bool FindUnreportedRunOrLoadTaint(nsINode& aRoot,
                                  nsTArray<nsCOMPtr<nsINode>>& aInShadowRoots);

// Foxhound: FindUnreportedRunOrLoadTaint for the shadow trees only.
void FindUnreportedTaintInShadowRoots(
    nsINode& aRoot, nsTArray<nsCOMPtr<nsINode>>& aInShadowRoots);

// Foxhound: Appends every node in aRoot's tree, shadow trees included, that
// holds run-or-load taint.
void CollectRunOrLoadTaint(nsINode& aRoot, nsTArray<nsCOMPtr<nsINode>>& aNodes);

// Foxhound: Marks every node in aRoot's tree, shadow trees included, that
// holds run-or-load taint.
void MarkRunOrLoadTaintReported(nsINode& aRoot);

// Foxhound: MarkRunOrLoadTaintReported for each child of aParent, for the
// nodes a markup sink such as innerHTML just parsed.
void MarkParsedTaintReported(nsINode& aParent);

// Foxhound: an empty location.search can hold no taint, so a
// URLSearchParams built from it would report no source. Location notes each
// empty part read for its global, and the next URLSearchParams built from an
// empty string in that global takes them all as sources. Main thread only.
void NoteEmptyLocationSearchRead(nsISupports* aGlobal,
                                 const char* aSource = "location.search");
// Takes the next source noted for aGlobal, or nullptr when none is left.
const char* TakeEmptyLocationSearchRead(nsISupports* aGlobal);

// Foxhound: Starts following the tainting.record_notify. prefs, which turn the
// foxhound-record notifications on and off.
void InitFoxhoundRecordNotify();

bool FoxhoundRecordNotifyEnabled();

// Foxhound: Queues one JSON object for the observers of foxhound-record, from
// any thread, unless aDedupKey was queued since the prefs last changed.
void QueueFoxhoundRecord(std::string&& aDedupKey, nsCString&& aJson);

#endif /* nsTaintingUtils_h__ */
