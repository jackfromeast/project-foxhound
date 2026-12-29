/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "StyleTaint.h"

#include <algorithm>

#include "mozilla/ClearOnShutdown.h"
#include "mozilla/DeclarationBlock.h"
#include "mozilla/Span.h"
#include "mozilla/StaticPtr.h"
#include "mozilla/dom/Document.h"
#include "mozilla/dom/Element.h"
#include "nsCSSProps.h"
#include "nsContentUtils.h"
#include "nsString.h"
#include "nsTArray.h"

namespace mozilla::dom {

namespace {

// The characters from mBegin to mEnd of a text.
struct Part {
  uint32_t mBegin = 0;
  uint32_t mEnd = 0;

  uint32_t Length() const { return mEnd - mBegin; }
  nsDependentSubstring In(const nsAString& aText) const {
    return Substring(aText, mBegin, Length());
  }
};

Part WholeOf(const nsAString& aText) { return {0, uint32_t(aText.Length())}; }

struct Property {
  NonCustomCSSPropertyId mId;
  // As the style system writes it, which also resolves an alias.
  nsCString mName;

  bool operator==(const Property&) const = default;
};

Property PropertyOf(const nsACString& aName) {
  const NonCustomCSSPropertyId id = nsCSSProps::LookupProperty(aName);
  return {id, id == eCSSProperty_UNKNOWN || id == eCSSPropertyExtra_variable
                  ? nsCString(aName)
                  : nsCString(nsCSSProps::GetStringValue(id))};
}

// The parts of a shorthand, or the property itself.
Span<const NonCustomCSSPropertyId> LonghandsOf(const Property& aProperty) {
  if (aProperty.mId == eCSSProperty_UNKNOWN ||
      !nsCSSProps::IsShorthand(aProperty.mId)) {
    return Span(&aProperty.mId, 1);
  }
  const NonCustomCSSPropertyId* longhands =
      nsCSSProps::SubpropertyEntryFor(aProperty.mId);
  size_t length = 0;
  while (longhands[length] != eCSSProperty_UNKNOWN) {
    length++;
  }
  return Span(longhands, length);
}

// Whether a declaration of a property sets another one, or a part of it.
bool SetsSomeOf(const Property& aSetter, const Property& aProperty) {
  if (aSetter.mId == aProperty.mId) {
    // Custom properties differ by their names.
    return aSetter == aProperty;
  }
  const auto own = LonghandsOf(aSetter);
  const auto all = LonghandsOf(aProperty);
  return std::find_first_of(all.begin(), all.end(), own.begin(), own.end()) !=
         all.end();
}

struct Declaration {
  // Of two that set a property the one with the higher weight counts, else the
  // last one that is valid.
  enum class Weight : uint8_t { Normal, Important, Change };

  Property mProperty;
  nsString mValue;
  uint32_t mBegin = 0;
  Weight mWeight = Weight::Normal;
};

// Takes white space off both ends, and comments off the start.
Part Trim(const nsAString& aText, Part aPart) {
  const auto isSpace = [&](uint32_t aAt) {
    return nsContentUtils::IsHTMLWhitespace(aText.CharAt(aAt));
  };
  while (aPart.mBegin < aPart.mEnd) {
    if (isSpace(aPart.mBegin)) {
      aPart.mBegin++;
    } else if (StringBeginsWith(aPart.In(aText), u"/*"_ns)) {
      const int32_t end = aText.Find(u"*/"_ns, aPart.mBegin + 2);
      aPart.mBegin =
          end < 0 ? aPart.mEnd : std::min(uint32_t(end) + 2, aPart.mEnd);
    } else {
      break;
    }
  }
  while (aPart.mBegin < aPart.mEnd && isSpace(aPart.mEnd - 1)) {
    aPart.mEnd--;
  }
  return aPart;
}

// The parts of |aWhole| between the characters that |aSeparates| holds for, but
// for empty ones. A character in quotes, brackets or a comment, or behind a
// backslash, separates nothing.
template <typename F>
nsTArray<Part> Split(const nsAString& aText, Part aWhole, F&& aSeparates) {
  nsTArray<Part> parts;
  uint32_t begin = aWhole.mBegin;
  uint32_t depth = 0;
  char16_t quote = 0;
  const auto endAt = [&](uint32_t aEnd) {
    if (const Part part = Trim(aText, {begin, aEnd}); part.Length()) {
      parts.AppendElement(part);
    }
    begin = aEnd + 1;
  };
  for (uint32_t i = aWhole.mBegin; i < aWhole.mEnd; i++) {
    const char16_t c = aText.CharAt(i);
    if (c == '\\') {
      i++;
    } else if (quote) {
      quote = c == quote ? 0 : quote;
    } else if (c == '/' && i + 1 < aWhole.mEnd && aText.CharAt(i + 1) == '*') {
      const int32_t end = aText.Find(u"*/"_ns, i + 2);
      i = end < 0 ? aWhole.mEnd : uint32_t(end) + 1;
    } else if (c == '"' || c == '\'') {
      quote = c;
    } else if (c == '(' || c == '[' || c == '{') {
      depth++;
    } else if (c == ')' || c == ']' || c == '}') {
      depth -= depth > 0;
    } else if (!depth && aSeparates(i)) {
      endAt(i);
    }
  }
  endAt(aWhole.mEnd);
  return parts;
}

nsTArray<Part> LayersOf(const nsAString& aValue) {
  return Split(aValue, WholeOf(aValue),
               [&](uint32_t aAt) { return aValue.CharAt(aAt) == ','; });
}

nsTArray<Part> WordsOf(const nsAString& aValue, Part aLayer) {
  return Split(aValue, aLayer, [&](uint32_t aAt) {
    const char16_t c = aValue.CharAt(aAt);
    return c == ',' || c == '/' || nsContentUtils::IsHTMLWhitespace(c);
  });
}

// The parser is asked about each word and about each row of them, so in a value
// with more of them, in all its layers together, it is not asked.
constexpr size_t kMaxWords = 32;

bool HasTooManyWords(const nsAString& aValue) {
  return WordsOf(aValue, WholeOf(aValue)).Length() > kMaxWords;
}

Part WithoutImportant(const nsAString& aText, Part aValue) {
  constexpr auto kImportant = u"important"_ns;
  if (!StringEndsWith(aValue.In(aText), kImportant,
                      nsCaseInsensitiveStringComparator)) {
    return aValue;
  }
  const Part rest =
      Trim(aText, {aValue.mBegin, aValue.mEnd - uint32_t(kImportant.Length())});
  return rest.Length() && aText.CharAt(rest.mEnd - 1) == '!'
             ? Trim(aText, {rest.mBegin, rest.mEnd - 1})
             : aValue;
}

// A value with the inputs in it. Some operations of the DOM leave ranges that
// are empty, overlap, or end behind the text. These go no further than here.
nsString InputsOf(const nsAString& aValue) {
  nsString value(aValue);
  if (value.isTainted()) {
    SafeStringTaint taint;
    uint32_t last = 0;
    for (const TaintRange& range : AttackerTaintOf(value.Taint())) {
      const uint32_t begin = std::max(range.begin(), last);
      const uint32_t end = std::min(range.end(), uint32_t(value.Length()));
      if (begin < end) {
        taint.append(TaintRange(begin, end, range.flow()));
        last = end;
      }
    }
    value.AssignTaint(taint);
  }
  return value;
}

nsTArray<Declaration> DeclarationsOf(const nsAString& aText) {
  nsTArray<Declaration> declarations;
  for (const Part& part : Split(aText, WholeOf(aText), [&](uint32_t aAt) {
         return aText.CharAt(aAt) == ';';
       })) {
    Maybe<uint32_t> colon;
    Split(aText, part, [&](uint32_t aAt) {
      if (!colon && aText.CharAt(aAt) == ':') {
        colon.emplace(aAt);
      }
      return false;
    });
    if (!colon) {
      continue;
    }
    const Part all = Trim(aText, {*colon + 1, part.mEnd});
    const Part value = WithoutImportant(aText, all);
    const auto name = Trim(aText, {part.mBegin, *colon}).In(aText);
    declarations.AppendElement(
        Declaration{PropertyOf(NS_ConvertUTF16toUTF8(name)),
                    InputsOf(value.In(aText)), value.mBegin,
                    value.mEnd < all.mEnd ? Declaration::Weight::Important
                                          : Declaration::Weight::Normal});
  }
  return declarations;
}

// What a property is when |aSet| has the value |aValue|. Empty when that is not
// valid.
nsString Parse(const StyleParsing& aParsing, const Property& aSet,
               const nsAString& aValue, const Property& aRead) {
  nsAutoCString style(aSet.mName);
  style.Append(':');
  AppendUTF16toUTF8(aValue, style);
  const RefPtr<DeclarationBlock> block =
      DeclarationBlock::FromCssText(style, aParsing.mUrlData, aParsing.mMode,
                                    nullptr, StyleCssRuleType::Style);
  nsAutoCString value;
  block->GetPropertyValue(aRead.mName, value);
  return NS_ConvertUTF8toUTF16(value);
}

// Where |aPart| stands in |aText|, each place apart from those before.
nsTArray<uint32_t> PlacesOf(const nsAString& aPart, const nsAString& aText) {
  MOZ_ASSERT(!aPart.IsEmpty(), "it stands everywhere");
  nsTArray<uint32_t> places;
  for (int32_t at = aText.Find(aPart); at >= 0;
       at = aText.Find(aPart, uint32_t(at) + aPart.Length())) {
    places.AppendElement(uint32_t(at));
  }
  return places;
}

// The taint of a text that the style system wrote for |aFrom|.
SafeStringTaint TaintOfRewritten(const nsAString& aFrom,
                                 const nsAString& aText) {
  if (!aFrom.isTainted() || aFrom == aText) {
    return aFrom.Taint().safeCopy();
  }
  const TaintRange& first = *aFrom.Taint().begin();
  if (first.begin() == 0 && first.end() == aFrom.Length()) {
    return SafeStringTaint(first.flow(), aText.Length());
  }
  SafeStringTaint taint;
  uint32_t end = 0;
  for (const TaintRange& range : aFrom.Taint()) {
    const auto text =
        Substring(aFrom, range.begin(), range.end() - range.begin());
    const nsTArray<uint32_t> before = PlacesOf(text, aFrom);
    const nsTArray<uint32_t> after = PlacesOf(text, aText);
    const size_t index = before.IndexOf(range.begin());
    if (before.Length() != after.Length() || index == before.NoIndex ||
        after[index] < end) {
      continue;
    }
    end = after[index] + text.Length();
    taint.append(TaintRange(after[index], end, range.flow()));
  }
  return taint;
}

// The same for a value of |aProperty| that is written with the same words in
// the same order.
Maybe<SafeStringTaint> TaintByWords(const StyleParsing& aParsing,
                                    const Property& aProperty,
                                    const nsAString& aFrom,
                                    const nsAString& aValue) {
  if (aFrom == aValue) {
    return Some(aFrom.Taint().safeCopy());
  }
  const nsTArray<Part> from = WordsOf(aFrom, WholeOf(aFrom));
  const nsTArray<Part> to = WordsOf(aValue, WholeOf(aValue));
  if (from.Length() != to.Length() || from.Length() > kMaxWords) {
    return Nothing();
  }
  SafeStringTaint taint;
  for (size_t i = 0; i < from.Length(); i++) {
    const auto word = from[i].In(aFrom);
    const auto written = to[i].In(aValue);
    if (word != written &&
        Parse(aParsing, aProperty, word, aProperty) != written) {
      return Nothing();
    }
    taint.concat(TaintOfRewritten(word, written), to[i].mBegin);
  }
  return Some(std::move(taint));
}

// Values that a property may have in place of |aValue|: first the same with
// other digits, then one of each kind, then its keywords. Without the keywords
// for all properties, which stand for a whole shorthand.
nsTArray<nsString> OthersThan(const Property& aProperty,
                              const nsAString& aValue) {
  nsString digits(aValue);
  for (char16_t& c : Span(digits.BeginWriting(), digits.Length())) {
    if (c >= '0' && c <= '9') {
      c = c == '0' ? '1' : c - 1;
    }
  }
  nsTArray<nsString> others{digits, u"1px"_ns, u"x"_ns, u"url(x)"_ns};
  bool isKnown;
  Servo_Property_GetCSSValuesForProperty(&aProperty.mName, &isKnown, &others);
  nsTArray<nsString> forAll;
  Servo_Property_GetCSSWideKeywords(&forAll);
  others.RemoveElementsBy(
      [&](const nsString& aOther) { return forAll.Contains(aOther); });
  return others;
}

// Whether some words of a shorthand set a part of it: another value in their
// place gives the part that value. A shorthand also fills in values that some
// of its words would give, such as the 1 of flex-shrink for flex: 1.
bool DoWordsSet(const StyleParsing& aParsing, const Property& aShorthand,
                const nsAString& aText, Part aWords, const Property& aPart,
                const nsAString& aValue, size_t aLayer) {
  bool isSameKind = true;
  for (const nsString& other : OthersThan(aPart, aWords.In(aText))) {
    nsString changed(aText);
    changed.Replace(aWords.mBegin, aWords.Length(), other);
    const nsString now = Parse(aParsing, aShorthand, changed, aPart);
    const nsString value = Parse(aParsing, aPart, other, aPart);
    // The 0 of flex: 0 1 0px is no length, which 1 shows and 1px does not.
    if (!now.IsEmpty() && value != aValue && (isSameKind || !value.IsEmpty())) {
      const nsTArray<Part> layers = LayersOf(now);
      return aLayer < layers.Length() && layers[aLayer].In(now) == value;
    }
    isSameKind = false;
  }
  return false;
}

// The words in a layer of a shorthand that give a part of it its value.
Maybe<Part> WordsFor(const StyleParsing& aParsing, const Property& aShorthand,
                     const nsAString& aText, Part aWithin, size_t aLayer,
                     const Property& aPart, const nsAString& aValue) {
  const nsTArray<Part> words = WordsOf(aText, aWithin);
  for (size_t length = 1; length <= words.Length(); length++) {
    for (size_t i = 0; i + length <= words.Length(); i++) {
      const Part some{words[i].mBegin, words[i + length - 1].mEnd};
      if (Parse(aParsing, aPart, some.In(aText), aPart) == aValue &&
          DoWordsSet(aParsing, aShorthand, aText, some, aPart, aValue,
                     aLayer)) {
        return Some(some);
      }
    }
  }
  return Nothing();
}

// Moves the taint of the value of a shorthand to that of a part of it, or the
// other way around.
enum class To { Part, Shorthand };
void MoveTaint(const StyleParsing& aParsing, To aTo, const Property& aShorthand,
               nsAString& aText, const Property& aPart, nsAString& aValue) {
  const nsTArray<Part> values = LayersOf(aValue);
  // One value, such as a line height, belongs to no layer.
  const nsTArray<Part> layers =
      values.Length() == 1 ? nsTArray<Part>{WholeOf(aText)} : LayersOf(aText);
  if (layers.Length() != values.Length() || HasTooManyWords(aText)) {
    return;
  }
  for (size_t i = 0; i < layers.Length(); i++) {
    if (!(aTo == To::Part ? layers[i].In(aText) : values[i].In(aValue))
             .isTainted()) {
      continue;
    }
    const Maybe<Part> words = WordsFor(aParsing, aShorthand, aText, layers[i],
                                       i, aPart, values[i].In(aValue));
    if (words && aTo == To::Part) {
      aValue.Taint().replace(
          values[i].mBegin, values[i].mEnd,
          TaintOfRewritten(words->In(aText), values[i].In(aValue)));
    } else if (words) {
      aText.Taint().replace(
          words->mBegin, words->mEnd,
          TaintOfRewritten(values[i].In(aValue), words->In(aText)));
    }
  }
}

// Gives the value of a property the taint of the declaration that set it.
void AssignTaintOf(const StyleParsing& aParsing,
                   nsTArray<Declaration>& aDeclarations,
                   const Property& aProperty, nsAString& aValue) {
  nsTArray<Declaration*> setters;
  bool isTainted = false;
  bool isBySameProperty = true;
  for (Declaration& declaration : aDeclarations) {
    if (SetsSomeOf(declaration.mProperty, aProperty)) {
      setters.AppendElement(&declaration);
      isTainted |= declaration.mValue.isTainted();
      isBySameProperty &= declaration.mProperty == aProperty;
    }
  }
  if (!isTainted || aValue.IsEmpty()) {
    return;
  }
  // The one that counts comes first.
  setters.Reverse();
  std::stable_sort(setters.begin(), setters.end(),
                   [](const Declaration* aOne, const Declaration* aOther) {
                     return aOne->mWeight > aOther->mWeight;
                   });
  const auto isSetBy = [&](Declaration* aSetter) {
    return Parse(aParsing, aSetter->mProperty, aSetter->mValue, aProperty) ==
           aValue;
  };
  const bool isShorthand = LonghandsOf(aProperty).Length() > 1;
  if (isBySameProperty || !isShorthand) {
    const auto setter =
        setters.Length() == 1 && setters[0]->mValue == aValue
            ? setters.begin()
            : std::find_if(setters.begin(), setters.end(), isSetBy);
    if (setter == setters.end()) {
      return;
    }
    const Property& own = (*setter)->mProperty;
    nsString& from = (*setter)->mValue;
    if (own != aProperty) {
      return MoveTaint(aParsing, To::Part, own, from, aProperty, aValue);
    }
    Maybe<SafeStringTaint> taint =
        TaintByWords(aParsing, aProperty, from, aValue);
    if (taint || !isShorthand) {
      return aValue.AssignTaint(taint ? *taint
                                      : TaintOfRewritten(from, aValue));
    }
  }
  // A shorthand that is written in another way, or was set by its parts.
  if (aProperty.mId == eCSSProperty_all || HasTooManyWords(aValue)) {
    return;
  }
  for (const NonCustomCSSPropertyId id : LonghandsOf(aProperty)) {
    const Property longhand{id, nsCString(nsCSSProps::GetStringValue(id))};
    for (Declaration* setter : setters) {
      if (!SetsSomeOf(setter->mProperty, longhand)) {
        continue;
      }
      nsString value =
          Parse(aParsing, setter->mProperty, setter->mValue, longhand);
      if (value.IsEmpty()) {
        continue;
      }
      if (setter->mValue.isTainted()) {
        nsTArray<Declaration> only;
        only.AppendElement(*setter);
        AssignTaintOf(aParsing, only, longhand, value);
        MoveTaint(aParsing, To::Shorthand, aProperty, aValue, longhand, value);
      }
      break;
    }
  }
}

}  // namespace

static void MoveTaintOf(const StyleParsing& aParsing,
                        nsTArray<Declaration>&& aFrom, nsAString& aTo) {
  SafeStringTaint taint;
  for (Declaration& to : DeclarationsOf(aTo)) {
    to.mValue.AssignTaint(EmptyTaint);
    AssignTaintOf(aParsing, aFrom, to.mProperty, to.mValue);
    taint.concat(to.mValue.Taint(), to.mBegin);
  }
  aTo.AssignTaint(taint);
}

nsCString KeptStyleValue(const StyleParsing& aParsing,
                         const nsACString& aProperty,
                         const nsACString& aValue) {
  const auto block = MakeRefPtr<DeclarationBlock>();
  nsAutoCString kept;
  if (Servo_DeclarationBlock_SetProperty(
          block->Raw(), &aProperty, &aValue, /* is_important */ false,
          aParsing.mUrlData, StyleParsingMode::DEFAULT, aParsing.mMode,
          /* loader */ nullptr, StyleCssRuleType::Style, {})) {
    block->GetPropertyValue(aProperty, kept);
  }
  return kept;
}

void CopyStyleTaint(const StyleParsing& aParsing, const nsAString& aFrom,
                    nsAString& aTo) {
  MoveTaintOf(aParsing, DeclarationsOf(aFrom), aTo);
}

static bool IsSameRange(const TaintRange& aOne, const TaintRange& aOther) {
  return aOne.begin() == aOther.begin() && aOne.end() == aOther.end() &&
         aOne.flow() == aOther.flow();
}

void StyleInputs::Update(const nsString& aStyle) {
  const bool isKnown =
      aStyle.Length() == mStyle.Length() &&
      (aStyle.get() == mStyle.get() || aStyle == mStyle) &&
      std::equal(aStyle.Taint().begin(), aStyle.Taint().end(),
                 mStyle.Taint().begin(), mStyle.Taint().end(), IsSameRange);
  mStyle = aStyle;
  if (isKnown) {
    return;
  }
  mInputs.Clear();
  mAnswers.Clear();
  for (const Declaration& declaration : DeclarationsOf(aStyle)) {
    if (declaration.mValue.isTainted()) {
      mInputs.AppendElement(declaration.mProperty.mName);
    }
  }
}

bool StyleInputs::HasInputFor(const nsACString& aProperty) const {
  const Property property = PropertyOf(aProperty);
  return std::any_of(mInputs.begin(), mInputs.end(), [&](const auto& aName) {
    return SetsSomeOf(PropertyOf(aName), property);
  });
}

// Moves the taint by its place when nothing but one declaration of |aChanged|
// differs, and that has none. The style system can write others in a new way,
// such as border for its four sides, and then the parser is asked.
static bool MoveTaintByPlace(const nsAString& aFrom, const Property& aChanged,
                             nsAString& aTo) {
  const auto isStart = [](const nsAString& aText, uint32_t aAt) {
    return aAt == 0 || (aAt > 1 && aText.CharAt(aAt - 1) == ' ' &&
                        aText.CharAt(aAt - 2) == ';');
  };
  const Span from(aFrom.BeginReading(), aFrom.Length());
  const Span to(aTo.BeginReading(), aTo.Length());
  uint32_t before =
      std::mismatch(from.begin(), from.end(), to.begin(), to.end()).first -
      from.begin();
  while (!isStart(aTo, before)) {
    before--;
  }
  uint32_t after = std::mismatch(from.rbegin(), from.rend() - before,
                                 to.rbegin(), to.rend() - before)
                       .first -
                   from.rbegin();
  while (after && (!isStart(aFrom, aFrom.Length() - after) ||
                   !isStart(aTo, aTo.Length() - after))) {
    after--;
  }
  const auto isOnlyChange = [&](const nsAString& aText) {
    const auto text = Substring(aText, before, aText.Length() - after - before);
    const int32_t end = text.Find(u"; "_ns);
    return text.IsEmpty() ||
           (StringBeginsWith(text,
                             NS_ConvertUTF8toUTF16(aChanged.mName) + u":"_ns) &&
            (end < 0 || uint32_t(end) + 2 == text.Length()));
  };
  const nsString inputs = InputsOf(aFrom);
  if (!isOnlyChange(aFrom) || !isOnlyChange(aTo) ||
      inputs.Taint().safeSubTaint(before, inputs.Length() - after).hasTaint()) {
    return false;
  }
  SafeStringTaint taint = inputs.Taint().safeSubTaint(0, before);
  taint.concat(
      inputs.Taint().safeSubTaint(inputs.Length() - after, inputs.Length()),
      aTo.Length() - after);
  aTo.AssignTaint(taint);
  return true;
}

void StyleInputs::CopyTaint(const StyleParsing& aParsing,
                            const nsString& aStyle, const nsACString& aProperty,
                            const nsAString& aValue, nsAString& aTo) {
  Update(aStyle);
  const Property changed = PropertyOf(aProperty);
  if (!HasStyleTaint(aValue.Taint()) && !HasInputFor(aProperty) &&
      MoveTaintByPlace(aStyle, changed, aTo)) {
    // The same declarations have an input as before.
    mAnswers.RemoveElementsBy([&](const Answer& aAnswer) {
      return SetsSomeOf(changed, PropertyOf(aAnswer.mProperty));
    });
    mStyle = aTo;
    return;
  }
  nsTArray<Declaration> from = DeclarationsOf(aStyle);
  if (!aValue.IsEmpty()) {
    from.AppendElement(
        Declaration{changed, InputsOf(aValue), 0, Declaration::Weight::Change});
  }
  MoveTaintOf(aParsing, std::move(from), aTo);
}

// A page that reads more values than this in turn asks the parser again.
constexpr size_t kMaxAnswers = 16;

void StyleInputs::CopyValueTaint(const StyleParsing& aParsing,
                                 const nsString& aStyle,
                                 const nsACString& aProperty,
                                 nsAString& aValue) {
  Update(aStyle);
  const Property property = PropertyOf(aProperty);
  if (!HasInputFor(aProperty)) {
    return;
  }
  for (const Answer& answer : mAnswers) {
    if (answer.mProperty == property.mName && answer.mValue == aValue) {
      return aValue.AssignTaint(answer.mValue.Taint());
    }
  }
  nsTArray<Declaration> from = DeclarationsOf(aStyle);
  AssignTaintOf(aParsing, from, property, aValue);
  if (mAnswers.Length() == kMaxAnswers) {
    mAnswers.Clear();
  }
  mAnswers.AppendElement(Answer{property.mName, nsString(aValue)});
}

StyleParsing StyleParsingOf(const Element& aElement) {
  return {aElement.GetURLDataForStyleAttr(),
          aElement.OwnerDoc()->GetCompatibilityMode()};
}

StyleInputs& StyleInputsOf(Element& aElement) {
  static StaticRefPtr<nsAtom> sName;
  if (!sName) {
    sName = NS_Atomize(u"foxhoundStyleInputs"_ns);
    ClearOnShutdown(&sName);
  }
  auto* inputs = static_cast<StyleInputs*>(aElement.GetProperty(sName));
  if (!inputs) {
    inputs = new StyleInputs();
    aElement.SetProperty(sName, inputs, nsINode::DeleteProperty<StyleInputs>);
  }
  return *inputs;
}

}  // namespace mozilla::dom
