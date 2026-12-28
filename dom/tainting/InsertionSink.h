/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_dom_InsertionSink_h
#define mozilla_dom_InsertionSink_h

#include "nsCOMPtr.h"
#include "nsGkAtoms.h"
#include "nsINode.h"
#include "nsString.h"
#include "nsTArray.h"

namespace mozilla {
class ErrorResult;
}  // namespace mozilla

namespace mozilla::dom {

// Foxhound: the sink of a script call that inserts aNode into aParent. It
// applies when the insertion makes aNode live: when it connects aNode to a
// document, adopts aNode from another document, or puts it into a connected
// script or style element. Documents loaded as data, such as those of
// DOMParser, never run anything, so insertions into them do not apply. After
// a successful insertion, Report() reports the inserted nodes if they hold
// run-or-load taint that no sink reported yet (see
// FindUnreportedRunOrLoadTaint), and marks that taint as reported once the
// report went out. The report holds the markup of the inserted nodes and of
// each tainted node in their shadow roots. Nothing is scanned before the
// insertion, so a throwing insertion costs nothing.
//
// A report runs code of the page, so Report() is the last thing of such a call.
class MOZ_STACK_CLASS InsertionSink final {
 public:
  // Construct it before the insertion, which empties an inserted
  // DocumentFragment.
  InsertionSink(const char* aName, bool (*aIsSinkEnabled)(), nsINode& aNode,
                const nsINode& aParent);

  void Report(const ErrorResult& aRv);

 private:
  const char* mName;
  AutoTArray<nsCOMPtr<nsINode>, 1> mInserted;
};

// Foxhound: the sink of append, prepend, before and after, which reports the
// markup of the inserted nodes with all of its taint, wherever they go, and
// each node in their shadow roots with run-or-load taint that no sink reported
// yet. The markup is left out when sinks have reported all of its taint.
class MOZ_STACK_CLASS MarkupSink final {
 public:
  // Construct it before the insertion, as InsertionSink.
  MarkupSink(const char* aName, nsINode& aNode);

  void Report();

 private:
  const char* mName;
  AutoTArray<nsCOMPtr<nsINode>, 1> mInserted;
  nsAutoString mMarkup;
};

// Foxhound: the sink of a write into a text, when the script that the text
// stands in starts by it. A script that has started runs nothing again, and one
// that does not start, such as one with another type or outside of a page,
// leaves its text to the sink of a later insertion.
class MOZ_STACK_CLASS ScriptTextSink final {
 public:
  // Construct it before the write, within which the script runs. Pages write
  // texts all the time, and nearly none is in a script.
  explicit ScriptTextSink(nsINode& aText) {
    nsINode* parent = aText.GetParentNode();
    if (MOZ_UNLIKELY(parent && (parent->IsHTMLElement(nsGkAtoms::script) ||
                                parent->IsSVGElement(nsGkAtoms::script)))) {
      Watch(aText, *parent);
    }
  }

  // aWritten is what the page wrote.
  void Report(const nsAString& aWritten) {
    if (MOZ_UNLIKELY(mScript)) {
      ReportWhenStarted(aWritten);
    }
  }

 private:
  void Watch(nsINode& aText, nsINode& aScript);
  void ReportWhenStarted(const nsAString& aWritten);

  // Both are null when the write can start no script.
  nsCOMPtr<nsINode> mText;
  nsCOMPtr<nsINode> mScript;
};

}  // namespace mozilla::dom

#endif  // mozilla_dom_InsertionSink_h
