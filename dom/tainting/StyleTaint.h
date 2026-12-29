/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_dom_StyleTaint_h
#define mozilla_dom_StyleTaint_h

#include "Taint.h"
#include "mozilla/RefPtr.h"
#include "mozilla/URLExtraData.h"
#include "nsCompatibility.h"
#include "nsString.h"
#include "nsTArray.h"

namespace mozilla::dom {

class Element;

// The style system keeps a style without the taint of its text and writes it
// anew, so these move the taint over, one property at a time. |aFrom| is what
// the page or the style system wrote.
//
// Which declaration gave a property its value, and which words of a shorthand
// gave a part of it its value, is asked of the parser. Within a value that is
// written in another way, such as url("a") for url(a), a range keeps its place
// only where its text stands as often as before. Otherwise the range is lost,
// so that no wrong character has one.
//
// Only inputs of an attacker count. The text of each answer of a server has
// taint, and so has the style of every element that a page builds from it. To
// follow that would slow down each write and read of these styles.

// Whether a style or a value has taint that is moved.
inline bool HasStyleTaint(const StringTaint& aTaint) {
  return aTaint.hasTaint() && CollectAttackerSourceMask(aTaint) != 0;
}

// How the style of an element is parsed.
struct StyleParsing {
  RefPtr<URLExtraData> mUrlData;
  nsCompatibility mMode;
};
StyleParsing StyleParsingOf(const Element& aElement);

// What the style system keeps of a value that a page writes for a property,
// such as url("a") for url(a). Empty when it refuses the value, as it does with
// "red;", which is fine in the text of a style.
nsCString KeptStyleValue(const StyleParsing& aParsing,
                         const nsACString& aProperty, const nsACString& aValue);

// For the text of a whole style.
void CopyStyleTaint(const StyleParsing& aParsing, const nsAString& aFrom,
                    nsAString& aTo);

// What the parser said about the style attribute of an element, which is kept
// beside it, since a page that moves an element writes and reads its style
// again and again. |aStyle| is the text of the attribute. It is held here, so
// the same buffer with the same flows is the same style.
class StyleInputs {
 public:
  // For the value of one property.
  void CopyValueTaint(const StyleParsing& aParsing, const nsString& aStyle,
                      const nsACString& aProperty, nsAString& aValue);

  // For the whole text |aTo| after one property got a value, or none when it
  // was removed. |aStyle| is the text before that.
  void CopyTaint(const StyleParsing& aParsing, const nsString& aStyle,
                 const nsACString& aProperty, const nsAString& aValue,
                 nsAString& aTo);

 private:
  struct Answer {
    nsCString mProperty;
    nsString mValue;
  };
  void Update(const nsString& aStyle);
  // Whether a declaration with an input sets the property or a part of it.
  bool HasInputFor(const nsACString& aProperty) const;

  nsString mStyle;
  // The properties whose declarations have an input.
  nsTArray<nsCString> mInputs;
  // The values that were read.
  nsTArray<Answer> mAnswers;
};

// Those of an element, which get made when it has none.
StyleInputs& StyleInputsOf(Element& aElement);

}  // namespace mozilla::dom

#endif  // mozilla_dom_StyleTaint_h
