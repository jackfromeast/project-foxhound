/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
/*
 * Modifications Copyright SAP SE. 2019-2021.  All rights reserved.
 */

#include "nsStyledElement.h"

#include "mozAutoDocUpdate.h"
#include "mozilla/DeclarationBlock.h"
#include "mozilla/RefPtr.h"
#include "mozilla/css/Loader.h"
#include "mozilla/dom/BindContext.h"
#include "mozilla/dom/CustomElementRegistry.h"
#include "mozilla/dom/Document.h"
#include "mozilla/dom/ElementInlines.h"
#include "mozilla/dom/MutationObservers.h"
#include "mozilla/dom/StyleTaint.h"
#include "mozilla/dom/StylePropertyMap.h"
#include "nsAttrValue.h"
#include "nsAttrValueInlines.h"
#include "nsAttrValueOrString.h"
#include "nsCSSProps.h"
#include "nsContentUtils.h"
#include "nsDOMCSSAttrDeclaration.h"
#include "nsDOMCSSDeclaration.h"
#include "nsGkAtoms.h"
#include "nsIMutationObserver.h"
#include "nsServiceManagerUtils.h"
#include "nsStyleUtil.h"
#include "nsTaintingUtils.h"
#include "nsXULElement.h"

using namespace mozilla;
using namespace mozilla::dom;

// Use the CC variant of this, even though this class does not define
// a new CC participant, to make QIing to the CC interfaces faster.
NS_IMPL_QUERY_INTERFACE_CYCLE_COLLECTION_INHERITED(nsStyledElement,
                                                   nsStyledElementBase,
                                                   nsStyledElement)

//----------------------------------------------------------------------
// nsIContent methods

bool nsStyledElement::ParseAttribute(int32_t aNamespaceID, nsAtom* aAttribute,
                                     const nsAString& aValue,
                                     nsIPrincipal* aMaybeScriptedPrincipal,
                                     nsAttrValue& aResult) {
  if (aAttribute == nsGkAtoms::style && aNamespaceID == kNameSpaceID_None) {
    ParseStyleAttribute(aValue, aMaybeScriptedPrincipal, aResult, false);
    return true;
  }

  return nsStyledElementBase::ParseAttribute(aNamespaceID, aAttribute, aValue,
                                             aMaybeScriptedPrincipal, aResult);
}

nsresult nsStyledElement::CheckTaintSinkSetAttr(int32_t aNamespaceID, nsAtom* aName,
                                                  const nsAString& aValue) {
  if (aNamespaceID == kNameSpaceID_None && aName == nsGkAtoms::style) {
    ReportTaintSink(aValue, "element.style", this);
  }

  return nsStyledElementBase::CheckTaintSinkSetAttr(aNamespaceID, aName, aValue);
}

void nsStyledElement::BeforeSetAttr(int32_t aNamespaceID, nsAtom* aName,
                                    const nsAttrValue* aValue, bool aNotify) {
  if (aNamespaceID == kNameSpaceID_None && aName == nsGkAtoms::style &&
      aValue) {
    SetMayHaveStyle();
  }

  return nsStyledElementBase::BeforeSetAttr(aNamespaceID, aName, aValue,
                                            aNotify);
}

void nsStyledElement::InlineStyleDeclarationWillChange(
    MutationClosureData& aData) {
  MOZ_ASSERT(!nsContentUtils::IsSafeToRunScript());
  MOZ_ASSERT(OwnerDoc()->UpdateNestingLevel() > 0,
             "Should be inside document update!");
  bool modification = false;
  // Foxhound: see MutationClosureData.
  if (const nsAttrValue* style = GetParsedAttr(nsGkAtoms::style);
      style && HasStyleTaint(style->GetAtomTaint())) {
    aData.mTaintedStyle.emplace();
    style->ToString(*aData.mTaintedStyle);
  }
  if (MayHaveStyle()) {
    CustomElementDefinition* definition = GetCustomElementDefinition();
    if (definition && definition->IsInObservedAttributeList(nsGkAtoms::style)) {
      nsAutoString oldValueStr;
      modification = GetAttr(nsGkAtoms::style, oldValueStr);
      if (modification) {
        aData.mOldValue.emplace();
        aData.mOldValue->SetTo(oldValueStr);
      }
    } else {
      modification = HasAttr(nsGkAtoms::style);
    }
  }

  aData.mModType =
      modification ? AttrModType::Modification : AttrModType::Addition;
  MutationObservers::NotifyAttributeWillChange(
      this, kNameSpaceID_None, nsGkAtoms::style, aData.mModType);

  // XXXsmaug In order to make attribute handling more consistent, consider to
  //         call BeforeSetAttr and pass kCallAfterSetAttr to
  //         SetAttrAndNotify in SetInlineStyleDeclaration.
  //         Handling of mozAutoDocUpdate may require changes in that case.
}

static nsCString PropertyNameOf(const MutationClosureData& aData) {
  return aData.mPropertyName
             ? nsCString(*aData.mPropertyName)
             : nsCString(nsCSSProps::GetStringValue(aData.mPropertyId));
}

// Foxhound: the taint of a style that a page has changed through its properties.
static void AssignStyleTaint(nsStyledElement& aElement,
                             const MutationClosureData& aData,
                             nsAttrValue& aStyle) {
  const nsACString* written =
      aData.mCssText ? aData.mCssText : aData.mPropertyValue;
  if (!aData.mTaintedStyle && !(written && HasStyleTaint(written->Taint()))) {
    return;
  }
  const StyleParsing parsing = StyleParsingOf(aElement);
  nsAutoString text;
  aStyle.ToString(text);
  if (aData.mCssText) {
    CopyStyleTaint(parsing, NS_ConvertUTF8toUTF16(*aData.mCssText), text);
  } else if (aData.mPropertyName ||
             aData.mPropertyId != eCSSProperty_UNKNOWN) {
    const NS_ConvertUTF8toUTF16 value(written ? *written : ""_ns);
    StyleInputsOf(aElement).CopyTaint(
        parsing, aData.mTaintedStyle ? *aData.mTaintedStyle : EmptyString(),
        PropertyNameOf(aData), value, text);
  } else if (aData.mTaintedStyle) {
    // An animation that is committed does not tell which properties it wrote.
    CopyStyleTaint(parsing, *aData.mTaintedStyle, text);
  }
  aStyle.SetAtomTaint(text.Taint());
}

void nsStyledElement::TakeInputsOfEqualStyle(MutationClosureData& aData) {
  const nsAttrValue* style = GetParsedAttr(nsGkAtoms::style);
  if (!style || style->Type() != nsAttrValue::eCSSDeclaration) {
    return;
  }
  const bool hasInput = HasStyleTaint(style->GetAtomTaint());
  if (!hasInput && !HasStyleTaint(aData.mPropertyValue->Taint())) {
    return;
  }
  const nsCString name = PropertyNameOf(aData);
  nsAutoCString value;
  style->GetCSSDeclarationValue()->GetPropertyValue(name, value);
  if (value.IsEmpty()) {
    return;
  }
  // A value that the parser refuses leaves the style as it is as well. An equal
  // one is mostly written in another way than the style system keeps it.
  const StyleParsing parsing = StyleParsingOf(*this);
  if (*aData.mPropertyValue != value &&
      KeptStyleValue(parsing, name, *aData.mPropertyValue) != value) {
    return;
  }
  const NS_ConvertUTF8toUTF16 written(*aData.mPropertyValue);
  NS_ConvertUTF8toUTF16 old(value);
  if (hasInput) {
    aData.mTaintedStyle.emplace();
    style->ToString(*aData.mTaintedStyle);
    StyleInputsOf(*this).CopyValueTaint(parsing, *aData.mTaintedStyle, name,
                                        old);
  }
  if (!HaveSameInputs(written.Taint(), old.Taint())) {
    AssignStyleTaint(*this, aData, const_cast<nsAttrValue&>(*style));
  }
}

nsresult nsStyledElement::SetInlineStyleDeclaration(
    StyleLockedDeclarationBlock& aDeclaration, MutationClosureData& aData) {
  MOZ_ASSERT(OwnerDoc()->UpdateNestingLevel(),
             "Should be inside document update!");

  nsAttrValue attrValue(
      MakeAndAddRef<DeclarationBlock>(do_AddRef(&aDeclaration)), nullptr);
  AssignStyleTaint(*this, aData, attrValue);
  SetMayHaveStyle();

  Document* document = GetComposedDoc();
  mozAutoDocUpdate updateBatch(document, true);
  return SetAttrAndNotify(kNameSpaceID_None, nsGkAtoms::style, nullptr,
                          aData.mOldValue.ptrOr(nullptr), attrValue, nullptr,
                          aData.mModType, true, kDontCallAfterSetAttr, document,
                          updateBatch);
}

// ---------------------------------------------------------------
// Others and helpers

nsDOMCSSDeclaration* nsStyledElement::Style() {
  Element::nsDOMSlots* slots = DOMSlots();

  if (!slots->mStyle) {
    // Just in case...
    ReparseStyleAttribute(/* aForceInDataDoc */ true);

    slots->mStyle = new nsDOMCSSAttributeDeclaration(this, false);
    SetMayHaveStyle();
  }

  return slots->mStyle;
}

StylePropertyMap* nsStyledElement::AttributeStyleMap() {
  nsDOMSlots* slots = DOMSlots();

  if (!slots->mAttributeStyleMap) {
    slots->mAttributeStyleMap = MakeRefPtr<StylePropertyMap>(this);
  }

  return slots->mAttributeStyleMap;
}

nsresult nsStyledElement::ReparseStyleAttribute(bool aForceInDataDoc) {
  if (!MayHaveStyle()) {
    return NS_OK;
  }
  const nsAttrValue* oldVal = mAttrs.GetAttr(nsGkAtoms::style);
  if (oldVal && oldVal->Type() != nsAttrValue::eCSSDeclaration) {
    nsAttrValue attrValue;
    nsAutoString stringValue;
    oldVal->ToString(stringValue);
    if (!stringValue.IsEmpty()) {
      // Prevent CSP errors from re-parsing a style that was already blocked.
      ParseStyleAttribute(stringValue, nullptr, attrValue, aForceInDataDoc);
      // Foxhound: see Element::SetAttrInternal.
      if (stringValue.isTainted() && !attrValue.IsEmptyString()) {
        attrValue.SetAtomTaint(stringValue.Taint());
      }
    }
    // Don't bother going through SetInlineStyleDeclaration; we don't
    // want to fire off mutation events or document notifications anyway
    bool oldValueSet;
    nsresult rv = SetAndSwapAttr(nsGkAtoms::style, attrValue, &oldValueSet);
    NS_ENSURE_SUCCESS(rv, rv);
  }

  return NS_OK;
}

nsDOMCSSDeclaration* nsStyledElement::GetExistingStyle() {
  Element::nsDOMSlots* slots = GetExistingDOMSlots();
  if (!slots) {
    return nullptr;
  }

  return slots->mStyle;
}

void nsStyledElement::ParseStyleAttribute(const nsAString& aValue,
                                          nsIPrincipal* aMaybeScriptedPrincipal,
                                          nsAttrValue& aResult,
                                          bool aForceInDataDoc) {
  Document* doc = OwnerDoc();
  bool isNativeAnon = IsInNativeAnonymousSubtree();

  if (!isNativeAnon &&
      !nsStyleUtil::CSPAllowsInlineStyle(this, doc, aMaybeScriptedPrincipal, 0,
                                         1, aValue, nullptr)) {
    return;
  }

  if (aForceInDataDoc || !doc->IsLoadedAsData() || GetExistingStyle() ||
      doc->IsStaticDocument()) {
    bool isCSS = true;  // assume CSS until proven otherwise

    if (!isNativeAnon) {  // native anonymous content always assumes CSS
      nsAutoString styleType;
      doc->GetHeaderData(nsGkAtoms::headerContentStyleType, styleType);
      if (!styleType.IsEmpty()) {
        isCSS = StringBeginsWith(styleType, u"text/css"_ns,
                                 nsASCIICaseInsensitiveStringComparator);
      }
    }

    if (isCSS &&
        aResult.ParseStyleAttribute(aValue, aMaybeScriptedPrincipal, this)) {
      return;
    }
  }

  aResult.SetTo(aValue);
}

nsresult nsStyledElement::BindToTree(BindContext& aContext, nsINode& aParent) {
  nsresult rv = nsStyledElementBase::BindToTree(aContext, aParent);
  NS_ENSURE_SUCCESS(rv, rv);

  if (HasAttr(nsGkAtoms::autofocus) && aContext.AllowsAutoFocus() &&
      (!IsSVGElement() || IsFocusableWithoutStyle())) {
    aContext.OwnerDoc().ElementWithAutoFocusInserted(this);
  }

  return NS_OK;
}
