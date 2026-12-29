/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "InsertionSink.h"

#include "mozilla/ErrorResult.h"
#include "mozilla/StaticPrefs_tainting.h"
#include "mozilla/dom/Document.h"
#include "nsContentUtils.h"
#include "nsIContentInlines.h"
#include "nsIScriptElement.h"
#include "nsTaintingUtils.h"

namespace mozilla::dom {

namespace {

// What an insertion of aNode puts into the tree, a node or the nodes of a
// fragment.
void AppendInsertedNodes(nsINode& aNode, nsTArray<nsCOMPtr<nsINode>>& aNodes) {
  if (!aNode.IsDocumentFragment()) {
    aNodes.AppendElement(&aNode);
    return;
  }
  for (nsIContent* child = aNode.GetFirstChild(); child;
       child = child->GetNextSibling()) {
    aNodes.AppendElement(child);
  }
}

bool MakesLive(const nsINode& aNode, const nsINode& aParent) {
  if (aNode.OwnerDoc() == aParent.OwnerDoc() &&
      (!aParent.IsInComposedDoc() ||
       (aNode.GetComposedDoc() == aParent.GetComposedDoc() &&
        !aParent.IsAnyOfHTMLElements(nsGkAtoms::script, nsGkAtoms::style) &&
        !aParent.IsAnyOfSVGElements(nsGkAtoms::script, nsGkAtoms::style)))) {
    return false;
  }
  return !aParent.OwnerDoc()->IsLoadedAsData();
}

void AppendMarkup(nsINode& aNode, nsAString& aMarkup) {
  nsAutoString markup;
  if (aNode.OwnerDoc()->IsHTMLDocument()) {
    nsContentUtils::SerializeNodeToMarkup(&aNode, false, markup, false, {});
  } else if (aNode.IsContent()) {
    aNode.AsContent()->GetTextForTaintCheck(markup);
  }
  aMarkup.Append(markup);
}

bool HasScriptStarted(nsINode& aScript) {
  const nsCOMPtr<nsIScriptElement> script = do_QueryInterface(&aScript);
  return script && script->HasStarted();
}

}  // namespace

InsertionSink::InsertionSink(const char* aName, bool (*aIsSinkEnabled)(),
                             nsINode& aNode, const nsINode& aParent)
    : mName(aName) {
  if (MakesLive(aNode, aParent) && StaticPrefs::tainting_active() &&
      aIsSinkEnabled()) {
    AppendInsertedNodes(aNode, mInserted);
  }
}

void InsertionSink::Report(const ErrorResult& aRv) {
  if (aRv.Failed() || mInserted.IsEmpty()) {
    return;
  }
  bool found = false;
  nsTArray<nsCOMPtr<nsINode>> inShadowRoots;
  for (nsINode* node : mInserted) {
    found |= FindUnreportedRunOrLoadTaint(*node, inShadowRoots);
  }
  if (!found) {
    return;
  }

  nsAutoString markup;
  for (nsINode* node : mInserted) {
    AppendMarkup(*node, markup);
  }
  // Taint inside a shadow root is not part of the inserted markup.
  for (nsINode* node : inShadowRoots) {
    AppendMarkup(*node, markup);
  }
  if (!ReportedTaintSink(markup, mName, mInserted[0])) {
    return;
  }
  for (nsINode* node : mInserted) {
    MarkRunOrLoadTaintReported(*node);
  }
}

MarkupSink::MarkupSink(const char* aName, nsINode& aNode) : mName(aName) {
  AppendInsertedNodes(aNode, mInserted);
  if (aNode.IsContent()) {
    aNode.AsContent()->GetTextForTaintCheck(mMarkup);
  }
  if (NeedsTaintSinkCheck(mMarkup) && !HoldsUnreportedTaint(aNode)) {
    mMarkup.Truncate();
  }
}

void MarkupSink::Report() {
  // The report asks whether the sink is on, which is a search by its name.
  if (!StaticPrefs::tainting_active()) {
    return;
  }
  nsTArray<nsCOMPtr<nsINode>> inShadowRoots;
  for (nsINode* node : mInserted) {
    if (!node->OwnerDoc()->IsLoadedAsData()) {
      FindUnreportedTaintInShadowRoots(*node, inShadowRoots);
    }
  }
  for (nsINode* node : inShadowRoots) {
    AppendMarkup(*node, mMarkup);
  }
  if (!ReportedTaintSink(mMarkup, mName, mInserted.SafeElementAt(0))) {
    return;
  }
  for (nsINode* node : mInserted) {
    MarkRunOrLoadTaintReported(*node);
  }
}

void ScriptTextSink::Watch(nsINode& aText, nsINode& aScript) {
  if (!HasScriptStarted(aScript)) {
    mText = &aText;
    mScript = &aScript;
  }
}

void ScriptTextSink::ReportWhenStarted(const nsAString& aWritten) {
  if (HasScriptStarted(*mScript) &&
      ReportedTaintSink(aWritten, "script.textContent", mScript)) {
    MarkRunOrLoadTaintReported(*mText);
  }
}

}  // namespace mozilla::dom
