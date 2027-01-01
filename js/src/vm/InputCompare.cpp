/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "vm/InputCompare.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <string_view>

#include "builtin/Number.h"
#include "js/friend/TaintInputReport.h"
#include "js/friend/WindowProxy.h"
#include "js/Wrapper.h"
#include "proxy/DOMProxy.h"
#include "util/Unicode.h"
#include "vm/BytecodeUtil.h"
#include "vm/FrameIter.h"
#include "vm/InputObject.h"
#include "vm/InputTable.h"
#include "vm/JSContext.h"
#include "vm/JSFunction.h"
#include "vm/NativeObject.h"
#include "vm/ProxyObject.h"
#include "vm/Realm.h"
#include "vm/RegExpObject.h"
#include "vm/SelfHosting.h"
#include "vm/StringType.h"

#include "vm/JSAtomUtils-inl.h"
#include "vm/NativeObject-inl.h"

using namespace js;

namespace {

// Comparisons on storage and cookie values compare names that the page's own
// storage or cookie code knows, so they are not recorded, except cookie values
// while InputCompareCookies() holds.
constexpr uint32_t kCompareSourceMask =
    kValidAttackerSourceMask & ~kStoredAttackerSourceMask;

// A string is an input when it carries one of these sources.
constexpr uint32_t kInputSourceMask =
    kCompareSourceMask | kCompareOnlySourceMask;

constexpr uint32_t kCookieAttackerSourceMask =
    AttackerSourceBit("cookieStore.get") | AttackerSourceBit("document.cookie");

// kInputSourceMask, and the cookie sources while InputCompareCookies() holds.
uint32_t InputSourceMask() {
  return InputCompareCookies() ? kInputSourceMask | kCookieAttackerSourceMask
                               : kInputSourceMask;
}

// Gecko cuts keys at 256 UTF-16 units and marks the cut, and excerpts at 128,
// both without splitting a character, so one more unit is copied.
constexpr size_t kKeyCopyLimit = 257;
constexpr size_t kExcerptCopyLimit = 129;

// An excerpt begins so many units before an input that stands behind the first
// half of what fits into it.
constexpr size_t kExcerptLead = 32;

// Array searches report at most this many pairs whose needle is an element,
// beyond the 96 needles per Array search site that Gecko keeps, and the pair that
// matched wherever it stands.
constexpr uint32_t kMaxArrayElementNeedles = 256;

// A TableSwitch reports at most this many case values per run, the needles
// per site that Gecko keeps.
constexpr uint32_t kMaxSwitchNeedles = 32;

struct OpInfo {
  const char* source;
  const char* operation;
  mozilla::Maybe<uint32_t> position = mozilla::Nothing();
};

OpInfo InfoOf(InputCompareOp op) {
  switch (op) {
    case InputCompareOp::StrictEq:
      return {"string", "StrictEq"};
    case InputCompareOp::StrictNe:
      return {"string", "StrictNe"};
    case InputCompareOp::Eq:
      return {"string", "Eq"};
    case InputCompareOp::Ne:
      return {"string", "Ne"};
    case InputCompareOp::ObjectIs:
      return {"string", "Object.is"};
    case InputCompareOp::ArrayIncludes:
      return {"Array", "includes"};
    case InputCompareOp::ArrayIndexOf:
      return {"Array", "indexOf"};
    case InputCompareOp::ArrayLastIndexOf:
      return {"Array", "lastIndexOf"};
  }
  MOZ_CRASH("Unexpected input compare op");
}

bool RecordGateOpen(JSContext* cx, bool enabled = InputComparisonsEnabled()) {
  MOZ_ASSERT(cx);
  return enabled && cx->suppressInputCompareRecordDepth_ == 0 &&
         cx->taintReportDispatchDepth == 0 && cx->inputReportCallbacks &&
         cx->realm() && !cx->realm()->isSystem();
}

// The attacker sources and the compare-only bit of str's taint.
uint32_t SourceMask(const JSString* str) {
  return str->isTainted() ? CollectSourceMask(str->taint()) : 0u;
}

constexpr uint32_t kMessageEventMask = AttackerSourceBit("MessageEvent");

// CollectSenders of a text whose sources are |mask|.
uint32_t SendersOf(const JSString* str, uint32_t mask) {
  return (mask & kMessageEventMask) != 0u ? CollectSenders(str->taint()) : 0u;
}

constexpr uint32_t kMessageSourceMask =
    kMessageEventMask | AttackerSourceBit("WebSocket.MessageEvent.data");

// Of two strings with sources the higher one is the input of the record, and the
// other one its needle: a message, which can come at any time, before what the
// page was opened with, before what a server wrote back, before the origin of a
// message. A cookie or a storage value is only ever the needle of these.
uint32_t InputRank(uint32_t mask) {
  if ((mask & kMessageSourceMask) != 0u) {
    return 4;
  }
  if ((mask & kCompareSourceMask & ~kReflectionSourceMask) != 0u) {
    return 3;
  }
  if ((mask & kCompareSourceMask) != 0u) {
    return 2;
  }
  return (mask & kCompareOnlySourceMask) != 0u ? 1 : 0;
}

// Whether the first of two strings is the input. Of two with the same rank it is.
bool IsFirstTheInput(uint32_t firstMask, uint32_t secondMask) {
  return firstMask != 0u &&
         (secondMask == 0u || InputRank(firstMask) >= InputRank(secondMask));
}

// Whether a string is an input whose comparison with this needle is recorded.
bool IsRecordedInput(uint32_t mask, uint32_t needleMask) {
  return needleMask == 0u ? (mask & InputSourceMask()) != 0u
                          : InputRank(mask) != 0;
}

// Walks the self-hosted frames between the record point and the page frame,
// innermost first, and calls |visit| with the name of each. Reflect_apply is
// skipped. Returns false when there is no page frame or a self-hosted frame
// has no name.
template <typename Visit>
bool WalkSelfHostedFrames(JSContext* cx, Visit visit,
                          JS::InputReadSite* site = nullptr) {
  JS::AutoSuppressGCAnalysis nogc(cx);
  for (AllFramesIter iter(cx); !iter.done(); ++iter) {
    if (!iter.hasScript() || !iter.script()->selfHosted()) {
      if (site) {
        ReadSiteOfFrame(iter, site);
      }
      return true;
    }
    if (!iter.isFunctionFrame()) {
      return false;
    }
    PropertyName* name = GetClonedSelfHostedFunctionName(iter.calleeTemplate());
    if (!name) {
      return false;
    }
    if (StringEqualsLiteral(name, "Reflect_apply")) {
      continue;
    }
    visit(name);
  }
  return false;
}

bool IsPageLevel(JSContext* cx, JS::InputReadSite* site = nullptr) {
  uint32_t count = 0;
  return WalkSelfHostedFrames(
             cx, [&count](PropertyName*) { count++; }, site) &&
         count == 0;
}

// Copies the first min(Cap, length) units of |root| without flattening it.
// A rope is walked from its root keeping (node, units still needed) pairs.
// Every child of a rope is non-empty, so each pending entry needs at least one
// unit and the stack never holds more than Cap - 1 entries.
template <size_t Cap>
size_t CopyStringPrefix(JSString* root, char16_t (&dst)[Cap]) {
  JS::AutoCheckCannotGC nogc;
  size_t total = std::min(Cap, size_t(root->length()));
  if (total == 0) {
    return 0;
  }
  struct Entry {
    JSString* node;
    size_t needed;
  };
  Entry stack[Cap - 1];
  size_t depth = 0;
  size_t written = 0;
  JSString* cur = root;
  size_t needed = total;
  for (;;) {
    while (cur->isRope()) {
      JSRope& rope = cur->asRope();
      JSString* left = rope.leftChild();
      size_t leftLength = left->length();
      if (leftLength < needed) {
        MOZ_RELEASE_ASSERT(depth < Cap - 1);
        stack[depth++] = {rope.rightChild(), needed - leftLength};
        needed = leftLength;
      }
      cur = left;
    }
    JSLinearString& linear = cur->asLinear();
    if (linear.hasLatin1Chars()) {
      const JS::Latin1Char* chars = linear.latin1Chars(nogc);
      for (size_t i = 0; i < needed; i++) {
        dst[written + i] = char16_t(chars[i]);
      }
    } else {
      std::memcpy(dst + written, linear.twoByteChars(nogc),
                  needed * sizeof(char16_t));
    }
    written += needed;
    if (depth == 0) {
      break;
    }
    Entry next = stack[--depth];
    cur = next.node;
    needed = next.needed;
  }
  MOZ_ASSERT(written == total);
  return written;
}

// Whether a needle is the origin of a message and its input an attacker string,
// as in `e.origin !== params.get("parentOrigin")`. Of all needles that are inputs
// themselves this one is a key, as readers know it.
bool IsOriginForInput(uint32_t needleMask, uint32_t inputMask) {
  return needleMask == kCompareOnlySourceMask &&
         (inputMask & kCompareSourceMask) != 0u;
}

// Each of them makes a string one of two inputs.
constexpr uint32_t kAnySourceMask =
    kValidAttackerSourceMask | kCompareOnlySourceMask;

// Where the excerpt of a text begins: at its start, or shortly before its first
// character with one of these sources when only that shows it. A range behind
// the end of the text would be a fault elsewhere, and must not become a read
// there.
size_t ExcerptBegin(const JSLinearString* text, uint32_t sources) {
  for (const TaintRange& range : text->taint()) {
    const TaintNode* head = range.flow().head();
    if (!head || (head->sourceMask() & sources) == 0u) {
      continue;
    }
    if (range.begin() < kExcerptCopyLimit / 2 ||
        range.begin() >= text->length()) {
      return 0;
    }
    const size_t begin = range.begin() - kExcerptLead;
    return unicode::IsTrailSurrogate(text->latin1OrTwoByteChar(begin))
               ? begin - 1
               : begin;
  }
  return 0;
}

struct Excerpt {
  size_t length = 0;
  size_t begin = 0;
  // Of the whole text.
  uint32_t hash = 0;
};

Excerpt CopyExcerpt(JSString* text, uint32_t sources,
                    char16_t (&dst)[kExcerptCopyLimit]) {
  Excerpt excerpt;
  // Without a context the flattening neither collects nor reports an error.
  JSLinearString* linear = text->ensureLinear(nullptr);
  if (!linear) {
    excerpt.length = CopyStringPrefix(text, dst);
    return excerpt;
  }
  excerpt.hash = HashInputString(linear);
  excerpt.begin = ExcerptBegin(linear, sources);
  excerpt.length =
      std::min(kExcerptCopyLimit, linear->length() - excerpt.begin);
  JS::AutoCheckCannotGC nogc;
  if (linear->hasLatin1Chars()) {
    std::copy_n(linear->latin1Chars(nogc) + excerpt.begin, excerpt.length, dst);
  } else {
    std::copy_n(linear->twoByteChars(nogc) + excerpt.begin, excerpt.length,
                dst);
  }
  return excerpt;
}

// Sets the value of a record to an excerpt of the input |text|.
void SetValue(JS::InputRecord& record, JSString* text,
              char16_t (&chars)[kExcerptCopyLimit]) {
  const Excerpt excerpt = CopyExcerpt(text, InputSourceMask(), chars);
  record.value = chars;
  record.valueLength = excerpt.length;
  record.valueBegin = excerpt.begin;
  record.valueHash = excerpt.hash;
}

// Where the page read the origin of a message that |text| is made of, or null.
const TaintLocation* OriginSiteOf(JSString* text) {
  for (const TaintRange& range : text->taint()) {
    if (range.flow().head()->compareOnlySourceMask() == 0u) {
      continue;
    }
    for (const TaintNode& node : range.flow()) {
      if (CompareOnlySourceBit(node.operation().name()) != 0u) {
        return &node.operation().location();
      }
    }
  }
  return nullptr;
}

void Report(JSContext* cx, JSString* haystack, uint32_t haystackMask,
            JSString* needle, bool present, OpInfo info,
            const char* flags = nullptr, const char* needleType = nullptr,
            const JS::InputReadSite* site = nullptr) {
  char16_t key[kKeyCopyLimit];
  char16_t excerpt[kExcerptCopyLimit];
  char16_t otherExcerpt[kExcerptCopyLimit];

  JS::InputRecord record;
  record.kind = "compare";
  record.source = info.source;
  record.operation = info.operation;
  record.position = info.position;
  record.flags = flags;
  record.needleType = needleType;
  record.otherSourceMask = SourceMask(needle);
  if (record.otherSourceMask == 0u ||
      IsOriginForInput(record.otherSourceMask, haystackMask)) {
    record.key = key;
    record.keyLength = CopyStringPrefix(needle, key);
    record.hasKey = true;
  } else if ((record.otherSourceMask & kSecretAttackerSourceMask) == 0u) {
    const Excerpt other = CopyExcerpt(needle, kAnySourceMask, otherExcerpt);
    record.otherValue = otherExcerpt;
    record.otherValueLength = other.length;
    record.otherValueBegin = other.begin;
    record.otherValueHash = other.hash;
  }
  record.present = present;
  record.taintSourceMask = haystackMask & kValidAttackerSourceMask;
  record.compareOnlySourceMask = haystackMask & kCompareOnlySourceMask;
  if (record.compareOnlySourceMask != 0u) {
    record.originSite = OriginSiteOf(haystack);
  } else if ((record.otherSourceMask & kCompareOnlySourceMask) != 0u) {
    record.originSite = OriginSiteOf(needle);
  }
  SetValue(record, haystack, excerpt);
  record.taint = &haystack->taint();
  record.textLength = haystack->length();
  record.senders = SendersOf(haystack, haystackMask);
  if (record.otherSourceMask != 0u) {
    record.otherTaint = &needle->taint();
    record.otherTextLength = needle->length();
    record.senders = mozilla::AddToHash(
        record.senders, SendersOf(needle, record.otherSourceMask));
  }
  record.site = site;
  JS::ReportInputRecord(cx, record);
}

// A symmetric pair. Returns whether it was reported.
bool RecordPair(JSContext* cx, JSString* lhs, JSString* rhs, bool equal,
                InputCompareOp op) {
  if (lhs == rhs || !RecordGateOpen(cx)) {
    return false;
  }
  const uint32_t lhsMask = SourceMask(lhs);
  const uint32_t rhsMask = SourceMask(rhs);
  if ((lhsMask | rhsMask) == 0u) {
    return false;
  }
  const bool isLhsInput = IsFirstTheInput(lhsMask, rhsMask);
  JSString* haystack = isLhsInput ? lhs : rhs;
  JSString* needle = isLhsInput ? rhs : lhs;
  const uint32_t mask = isLhsInput ? lhsMask : rhsMask;
  // Nothing collects garbage before the report, so the site stays valid.
  JS::InputReadSite site;
  if (!IsRecordedInput(mask, isLhsInput ? rhsMask : lhsMask) ||
      needle->empty() || !IsPageLevel(cx, &site)) {
    return false;
  }
  Report(cx, haystack, mask, needle, equal, InfoOf(op), nullptr, nullptr,
         site.filename ? &site : nullptr);
  return true;
}

// The source mask of a directed operation's input, or 0 when the operation is
// not recorded.
uint32_t DirectedInputMask(JSString* input, JSString* needle) {
  const uint32_t mask = SourceMask(input);
  if (mask == 0u) {
    return 0u;
  }
  return IsRecordedInput(mask, needle ? SourceMask(needle) : 0u) ? mask : 0u;
}

// Reports |input|, whose mask is |mask|, compared with |number|, after the
// gate and frame checks.
void ReportNumber(JSContext* cx, HandleString input, uint32_t mask,
                  double number, bool equal, InputCompareOp op) {
  if (std::isnan(number)) {
    return;
  }
  JSString* needle = NumberToString<CanGC>(cx, number);
  if (!needle) {
    cx->clearPendingException();
    return;
  }
  Report(cx, input, mask, needle, equal, InfoOf(op), nullptr, "number");
}

// The named self-hosted frames of a record point, innermost first.
struct SelfHostedFrames {
  static constexpr size_t Max = 4;
  PropertyName* names[Max] = {};
  size_t count = 0;
};

bool ReadSelfHostedFrames(JSContext* cx, SelfHostedFrames* frames,
                          JS::InputReadSite* site = nullptr) {
  return WalkSelfHostedFrames(
      cx,
      [frames](PropertyName* name) {
        if (frames->count < SelfHostedFrames::Max) {
          frames->names[frames->count] = name;
        }
        frames->count++;
      },
      site);
}

bool IsOnlyFrame(const SelfHostedFrames& frames, const char* name) {
  return frames.count == 1 &&
         StringEqualsAscii(frames.names[0], name, strlen(name));
}

// The operation of a string search record, or null when it is not recorded.
const char* SearchOperation(JSContext* cx, InputSearch search, bool present,
                            bool isOfPart) {
  SelfHostedFrames frames;
  if (!ReadSelfHostedFrames(cx, &frames)) {
    return nullptr;
  }
  switch (search) {
    case InputSearch::Includes:
      return frames.count == 0 ? "includes" : nullptr;
    case InputSearch::LastIndexOf:
      return frames.count == 0 ? "lastIndexOf" : nullptr;
    case InputSearch::StartsWith:
      return frames.count == 0 ? "startsWith" : nullptr;
    case InputSearch::EndsWith:
      return frames.count == 0 ? "endsWith" : nullptr;
    case InputSearch::IndexOf:
      if (frames.count == 0) {
        return "indexOf";
      }
      if (IsOnlyFrame(frames, "String_replace")) {
        return "replace";
      }
      // A callable replacer's loop ends with a miss past the first match.
      if (IsOnlyFrame(frames, "String_replaceAll") &&
          (present || !isOfPart)) {
        return "replaceAll";
      }
      return nullptr;
    case InputSearch::FlatSearch:
      return IsOnlyFrame(frames, "String_search") ? "search" : nullptr;
    case InputSearch::FlatMatch:
      return IsOnlyFrame(frames, "String_match") ? "match" : nullptr;
    case InputSearch::Replace:
      return IsOnlyFrame(frames, "String_replace") ? "replace" : nullptr;
    case InputSearch::ReplaceAll:
      return IsOnlyFrame(frames, "String_replaceAll") ? "replaceAll"
                                                       : nullptr;
    case InputSearch::Split:
      return IsOnlyFrame(frames, "String_split") ? "split" : nullptr;
  }
  MOZ_CRASH("Unexpected input search");
}

// Whether the miss that ends a loop the engine runs itself is dropped.
enum class TrailingMiss : uint8_t { Kept, DroppedIfGlobal, Dropped };

struct RegExpOp {
  const char* frame;
  const char* operation;
  TrailingMiss trailing;
};

constexpr RegExpOp kRegExpOps[] = {
    {"RegExpTest", "test", TrailingMiss::Kept},
    {"RegExp_prototype_Exec", "exec", TrailingMiss::Kept},
    {"String_match", "match", TrailingMiss::DroppedIfGlobal},
    {"RegExpMatch", "match", TrailingMiss::DroppedIfGlobal},
    {"RegExpStringIteratorNext", "matchAll", TrailingMiss::Dropped},
    {"String_search", "search", TrailingMiss::Kept},
    {"RegExpSearch", "search", TrailingMiss::Kept},
    {"String_replace", "replace", TrailingMiss::DroppedIfGlobal},
    {"RegExpReplace", "replace", TrailingMiss::DroppedIfGlobal},
    {"String_replaceAll", "replaceAll", TrailingMiss::DroppedIfGlobal},
    {"String_split", "split", TrailingMiss::Dropped},
    {"RegExpSplit", "split", TrailingMiss::Dropped},
};

const RegExpOp* FindRegExpOp(PropertyName* name) {
  for (const RegExpOp& op : kRegExpOps) {
    if (StringEqualsAscii(name, op.frame, strlen(op.frame))) {
      return &op;
    }
  }
  return nullptr;
}

// The operation of a RegExp record: the outermost self-hosted frame that is
// a RegExp or String method. Other self-hosted code that drives it, such as
// Array.from over a matchAll iterator, is skipped.
const RegExpOp* RegExpOperation(JSContext* cx) {
  const RegExpOp* found = nullptr;
  bool walked = WalkSelfHostedFrames(cx, [&found](PropertyName* name) {
    if (const RegExpOp* op = FindRegExpOp(name)) {
      found = op;
    }
  });
  return walked ? found : nullptr;
}

// The flags in the order RegExp.prototype.flags gives them.
void FormatFlags(JS::RegExpFlags flags, char (&out)[9]) {
  size_t n = 0;
  if (flags.hasIndices()) {
    out[n++] = 'd';
  }
  if (flags.global()) {
    out[n++] = 'g';
  }
  if (flags.ignoreCase()) {
    out[n++] = 'i';
  }
  if (flags.multiline()) {
    out[n++] = 'm';
  }
  if (flags.dotAll()) {
    out[n++] = 's';
  }
  if (flags.unicode()) {
    out[n++] = 'u';
  }
  if (flags.unicodeSets()) {
    out[n++] = 'v';
  }
  if (flags.sticky()) {
    out[n++] = 'y';
  }
  out[n] = 0;
}

OpInfo InfoOf(InputLookupOp op) {
  switch (op) {
    case InputLookupOp::GetElem:
      return {"object", "GetElem"};
    case InputLookupOp::In:
      return {"object", "In"};
    case InputLookupOp::HasOwn:
      return {"object", "HasOwn"};
    case InputLookupOp::MapGet:
      return {"Map", "MapGet"};
    case InputLookupOp::MapHas:
      return {"Map", "MapHas"};
    case InputLookupOp::SetHas:
      return {"Set", "SetHas"};
  }
  MOZ_CRASH("Unexpected input lookup op");
}

InputTableNames NamesFor(InputLookupOp op) {
  return op == InputLookupOp::MapGet || op == InputLookupOp::MapHas ||
                 op == InputLookupOp::SetHas
             ? InputTableNames::Keys
             : InputTableNames::Properties;
}

// Whether the page itself makes the lookup, for HasOwn through one of the two
// methods that end in it.
bool IsLookupOfPage(JSContext* cx, InputLookupOp op, JS::InputReadSite* site) {
  SelfHostedFrames frames;
  if (!ReadSelfHostedFrames(cx, &frames, site)) {
    return false;
  }
  return op == InputLookupOp::HasOwn
             ? IsOnlyFrame(frames, "ObjectHasOwn") ||
                   IsOnlyFrame(frames, "Object_hasOwnProperty")
             : frames.count == 0;
}

// The source mask of a key whose lookup in |table| is recorded, or else 0.
uint32_t LookupMask(JSObject* table, JSLinearString* key,
                    InputTableNames names) {
  uint32_t index;
  if (key->empty() ||
      (names == InputTableNames::Properties && key->isIndex(&index))) {
    return 0u;
  }
  // The names of an attacker are none that the page accepts. Such an object
  // makes property records alone.
  JSObject* source = UnwrapInputObjectSource(table);
  JSObject* marked = source ? FindInputObjectOnProtoChain(source) : nullptr;
  if (marked && HasInputKey(marked)) {
    return 0u;
  }
  return DirectedInputMask(key, nullptr);
}

// Whether |table| has a property |key|, as far as that can be told without
// running code.
bool HasPropertyPure(JSContext* cx, HandleObject table,
                     Handle<JSLinearString*> key) {
  JSAtom* atom = AtomizeString(cx, key);
  if (!atom) {
    cx->clearPendingException();
    return false;
  }
  NativeObject* holder;
  PropertyResult prop;
  return LookupPropertyPure(cx, table, AtomToId(atom), &holder, &prop) &&
         prop.isFound();
}

}  // namespace

InputCompareOp js::InputCompareOpForJSOp(JSOp op) {
  switch (op) {
    case JSOp::StrictEq:
      return InputCompareOp::StrictEq;
    case JSOp::StrictNe:
      return InputCompareOp::StrictNe;
    case JSOp::Eq:
      return InputCompareOp::Eq;
    case JSOp::Ne:
      return InputCompareOp::Ne;
    default:
      MOZ_CRASH("Unexpected equality op");
  }
}

void js::RecordInputCompareEquality(JSContext* cx, HandleString lhs,
                                    HandleString rhs, bool equal,
                                    InputCompareOp op) {
  RecordPair(cx, lhs, rhs, equal, op);
}

void js::RecordInputCompareValues(JSContext* cx, HandleValue lhs,
                                  HandleValue rhs, bool equal,
                                  InputCompareOp op) {
  if (lhs.isString() && rhs.isString()) {
    RecordPair(cx, lhs.toString(), rhs.toString(), equal, op);
  } else if (lhs.isString() && rhs.isNumber()) {
    RootedString input(cx, lhs.toString());
    RecordInputCompareNumber(cx, input, rhs.toNumber(), equal, op);
  } else if (rhs.isString() && lhs.isNumber()) {
    RootedString input(cx, rhs.toString());
    RecordInputCompareNumber(cx, input, lhs.toNumber(), equal, op);
  }
}

bool js::MayBeWindowProxy(JSObject* obj) {
  return obj->is<ProxyObject>() &&
         (IsWindowProxy(obj) || IsWrapper(obj) || IsDOMRemoteProxyObject(obj));
}

void js::RecordInputCompareWindows(JSContext* cx, HandleValue lhs,
                                   HandleValue rhs, bool equal,
                                   InputCompareOp op) {
  if (cx->realm()->realmFuses.noMessageSourceReadFuse.intact()) {
    return;
  }
  RootedObject left(cx, &lhs.toObject());
  RootedObject right(cx, &rhs.toObject());
  RecordInputCompareWindows(cx, left, right, equal, op, 0);
}

void js::RecordInputCompareWindows(JSContext* cx, HandleObject lhs,
                                   HandleObject rhs, bool equal,
                                   InputCompareOp op, uint64_t place) {
  if ((!MayBeWindowProxy(lhs) && !MayBeWindowProxy(rhs)) ||
      !RecordGateOpen(cx) || (place == 0 && !IsPageLevel(cx))) {
    return;
  }
  JS::InputRecord record;
  record.kind = "compare";
  record.source = "window";
  record.operation = InfoOf(op).operation;
  record.leftObject = lhs.address();
  record.rightObject = rhs.address();
  record.place = place;
  record.present = equal;
  JS::ReportInputRecord(cx, record);
}

JS_PUBLIC_API void JS::NoteMessageSourceRead(JSContext* cx, Realm* realm) {
  RealmFuses& fuses = realm->realmFuses;
  fuses.noMessageSourceReadFuse.popFuse(cx, fuses);
}

void js::RecordInputCompareArrayElement(JSContext* cx, HandleValue element,
                                        HandleValue searchElement, bool equal,
                                        InputCompareOp op) {
  if (element.isString() && searchElement.isString()) {
    RecordPair(cx, searchElement.toString(), element.toString(), equal, op);
  } else if (element.isNumber() && searchElement.isString()) {
    RootedString input(cx, searchElement.toString());
    RecordInputCompareNumber(cx, input, element.toNumber(), equal, op);
  }
}

void js::RecordInputCompareNumber(JSContext* cx, HandleString input,
                                  double number, bool equal,
                                  InputCompareOp op) {
  if (std::isnan(number) || !RecordGateOpen(cx)) {
    return;
  }
  uint32_t mask = DirectedInputMask(input, nullptr);
  if (mask == 0u || !IsPageLevel(cx)) {
    return;
  }
  ReportNumber(cx, input, mask, number, equal, op);
}

void js::RecordInputCompareTableSwitch(JSContext* cx, HandleScript script,
                                       jsbytecode* pc, HandleValue value) {
  MOZ_ASSERT(JSOp(*pc) == JSOp::TableSwitch);
  if (!value.isString() || !RecordGateOpen(cx)) {
    return;
  }
  RootedString input(cx, value.toString());
  uint32_t mask = DirectedInputMask(input, nullptr);
  if (mask == 0u || !IsPageLevel(cx)) {
    return;
  }
  int32_t low = GET_JUMP_OFFSET(pc + JUMP_OFFSET_LEN);
  int32_t high = GET_JUMP_OFFSET(pc + 2 * JUMP_OFFSET_LEN);
  uint32_t defaultOffset = script->pcToOffset(pc) + GET_JUMP_OFFSET(pc);
  uint32_t recorded = 0;
  for (int64_t i = low; i <= high && recorded < kMaxSwitchNeedles; i++) {
    if (script->tableSwitchCaseOffset(pc, uint32_t(i - low)) ==
        defaultOffset) {
      continue;
    }
    ReportNumber(cx, input, mask, double(i), false, InputCompareOp::StrictEq);
    recorded++;
  }
}

bool js::MayRecordInputCompareSearch(JSContext* cx, JSString* haystack,
                                     JSString* needle) {
  return haystack != needle && !needle->empty() && RecordGateOpen(cx) &&
         DirectedInputMask(haystack, needle) != 0u;
}

void js::RecordInputCompareSearch(JSContext* cx, HandleString haystack,
                                  HandleString needle, bool present,
                                  InputSearch search,
                                  const mozilla::Maybe<uint32_t>& position) {
  if (!MayRecordInputCompareSearch(cx, haystack, needle)) {
    return;
  }
  uint32_t mask = DirectedInputMask(haystack, needle);
  const char* operation =
      SearchOperation(cx, search, present, position.isSome());
  if (!operation) {
    return;
  }
  Report(cx, haystack, mask, needle, present, {"string", operation, position});
}

// JS::InputRecord::position of a search for |args[0]| in a text of |length|
// characters.
static mozilla::Maybe<uint32_t> PositionOfSearch(const CallArgs& args,
                                                 InputSearch search,
                                                 bool present,
                                                 uint32_t length) {
  if (args.length() < 2 || !args[1].isNumber() ||
      std::isnan(args[1].toNumber())) {
    return mozilla::Nothing();
  }
  const uint32_t position =
      uint32_t(std::clamp(args[1].toNumber(), 0.0, double(length)));
  // Whether the answer holds for the whole text. What a search finds in a part
  // is in the whole text too, but these two ask for one place.
  bool holds = false;
  switch (search) {
    case InputSearch::StartsWith:
      holds = position == 0;
      break;
    case InputSearch::EndsWith:
      holds = position == length;
      break;
    case InputSearch::LastIndexOf:
      // It is the last place where the needle can begin.
      holds = present || position + args[0].toString()->length() >= length;
      break;
    default:
      holds = present || position == 0;
  }
  return holds ? mozilla::Nothing() : mozilla::Some(position);
}

void js::RecordInputCompareSearchNative(JSContext* cx, const CallArgs& args,
                                        InputSearch search) {
  // A receiver or needle that is no string was converted inside the native,
  // and converting it again here could run script.
  if (!args.thisv().isString() || !args.get(0).isString()) {
    return;
  }
  bool present = args.rval().isBoolean() ? args.rval().toBoolean()
                                         : args.rval().toNumber() != -1;
  RootedString haystack(cx, args.thisv().toString());
  RootedString needle(cx, args[0].toString());
  RecordInputCompareSearch(
      cx, haystack, needle, present, search,
      PositionOfSearch(args, search, present, haystack->length()));
}

bool js::IsJoinOfStringMethod(JSContext* cx) {
  // Optimized code tells which script a join is in.
  if (cx->taintSite && !cx->taintSite->script->selfHosted()) {
    return false;
  }
  bool found = false;
  bool walked = WalkSelfHostedFrames(cx, [&found](PropertyName* name) {
    JS::AutoCheckCannotGC nogc;
    const std::string_view text(
        reinterpret_cast<const char*>(name->latin1Chars(nogc)), name->length());
    // For concat and String.raw the joins are what the page called them for.
    found = found || text == "ArrayToLocaleString" ||
            (text.starts_with("String_") && text != "String_concat" &&
             text != "String_static_raw");
  });
  return walked && found;
}

static bool IsStringMethod(const RegExpOp* op) {
  return strncmp(op->frame, "String_", strlen("String_")) == 0;
}

const char* js::StringMethodOfRegExp(JSContext* cx) {
  const RegExpOp* op = RegExpOperation(cx);
  return op && IsStringMethod(op) ? op->operation : nullptr;
}

const char* js::StepOfRegExpMatch(JSContext* cx) {
  const RegExpOp* called = nullptr;
  bool isForFunction = false;
  bool walked = WalkSelfHostedFrames(cx, [&](PropertyName* name) {
    if (const RegExpOp* op = FindRegExpOp(name)) {
      called = op;
    }
    // The function of a replace gets the match, which then may never come back
    // into the result of the replace.
    isForFunction = isForFunction ||
                    StringEqualsLiteral(name, "RegExpLocalReplaceOptFunc") ||
                    StringEqualsLiteral(name, "RegExpGlobalReplaceOptFunc") ||
                    StringEqualsLiteral(name, "RegExpGlobalReplaceOptElemBase");
  });
  if (walked && called && IsStringMethod(called)) {
    return isForFunction ? called->operation : nullptr;
  }
  return walked && called && strcmp(called->operation, "matchAll") == 0
             ? called->operation
             : "RegExp.prototype.exec";
}

void js::RecordInputCompareRegExp(JSContext* cx, HandleString input,
                                  Handle<RegExpObject*> regexp, bool matched,
                                  int32_t lastIndex) {
  if (!RecordGateOpen(cx)) {
    return;
  }
  uint32_t mask = DirectedInputMask(input, nullptr);
  // A pattern can hold a piece of a cookie that has no taint, such as a number,
  // so a cookie input makes no RegExp record.
  if ((mask & kInputSourceMask) == 0u) {
    return;
  }
  const RegExpOp* op = RegExpOperation(cx);
  if (!op) {
    return;
  }
  JS::RegExpFlags flags = regexp->getFlags();
  if (!matched && lastIndex > 0 &&
      (op->trailing == TrailingMiss::Dropped ||
       (op->trailing == TrailingMiss::DroppedIfGlobal && flags.global()))) {
    return;
  }
  Rooted<JSLinearString*> source(cx, regexp->sourceText());
  if (source->empty()) {
    return;
  }
  Rooted<JSLinearString*> key(cx, EscapeRegExpPattern(cx, source));
  if (!key) {
    cx->clearPendingException();
    return;
  }
  char flagChars[9];
  FormatFlags(flags, flagChars);
  Report(cx, input, mask, key, matched,
         {"RegExp", op->operation,
          !matched && lastIndex > 0 ? mozilla::Some(uint32_t(lastIndex))
                                    : mozilla::Nothing()},
         flagChars);
}

void js::RecordInputCompareArraySearch(JSContext* cx, HandleObject array,
                                       HandleValue searchElement,
                                       uint32_t start, uint32_t end,
                                       InputCompareOp op) {
  if (!searchElement.isString() || !array->is<NativeObject>() ||
      !RecordGateOpen(cx)) {
    return;
  }
  const bool forward = start <= end;
  auto next = [forward](uint32_t i) { return forward ? i + 1 : i - 1; };
  auto inRange = [forward, end](uint32_t i) {
    return forward ? i <= end : i >= end;
  };

  RootedString search(cx, searchElement.toString());
  const uint32_t searchMask = SourceMask(search);
  const bool searchIsInput = searchMask != 0u;
  if (!searchIsInput) {
    // Most searches touch no input at all, so look before rooting anything.
    JS::AutoCheckCannotGC nogc;
    NativeObject* nobj = &array->as<NativeObject>();
    bool anyInput = false;
    for (uint32_t i = start;; i = next(i)) {
      if (i >= nobj->getDenseInitializedLength()) {
        break;
      }
      const Value& v = nobj->getDenseElement(i);
      if (v.isString() && SourceMask(v.toString()) != 0u) {
        anyInput = true;
        break;
      }
      if (i == end) {
        break;
      }
    }
    if (!anyInput) {
      return;
    }
  }

  RootedString element(cx);
  uint32_t recorded = 0;
  bool recordedMiss = false;
  // Number elements are needles of a search element that is an input.
  uint32_t numberMask = 0u;
  if (searchIsInput && IsPageLevel(cx)) {
    numberMask = DirectedInputMask(search, nullptr);
  }
  for (uint32_t i = start;; i = next(i)) {
    NativeObject* nobj = &array->as<NativeObject>();
    if (i >= nobj->getDenseInitializedLength()) {
      break;
    }
    const Value& v = nobj->getDenseElement(i);
    const bool isFull = recorded >= kMaxArrayElementNeedles;
    if (numberMask != 0u && !isFull && v.isNumber() &&
        !std::isnan(v.toNumber())) {
      ReportNumber(cx, search, numberMask, v.toNumber(), false, op);
      recorded++;
    } else if (v.isString()) {
      element = v.toString();
      bool equal = false;
      if (!EqualStrings(cx, element, search, &equal)) {
        cx->clearPendingException();
        return;
      }
      // When the needle is the search element, one miss tells as much as
      // many.
      bool searchIsNeedle = !IsFirstTheInput(searchMask, SourceMask(element));
      bool skip = !equal && (searchIsNeedle ? recordedMiss : isFull);
      if (!skip && RecordPair(cx, search, element, equal, op)) {
        recordedMiss = recordedMiss || (searchIsNeedle && !equal);
        recorded += searchIsNeedle ? 0 : 1;
      }
      if (equal) {
        return;
      }
    }
    if (i == end || !inRange(next(i))) {
      break;
    }
  }
}

void js::RecordInputLookup(JSContext* cx, HandleObject table, HandleValue key,
                           mozilla::Maybe<bool> found, InputLookupOp op) {
  if (!MayRecordInputLookup(key) || !RecordGateOpen(cx, true)) {
    return;
  }
  Rooted<JSLinearString*> text(cx, key.toString()->ensureLinear(cx));
  if (!text) {
    cx->clearPendingException();
    return;
  }
  const uint32_t mask = LookupMask(table, text, NamesFor(op));
  if (mask == 0u) {
    return;
  }
  // This can collect garbage, and the site is valid until then.
  const bool present = found ? *found : HasPropertyPure(cx, table, text);
  JS::InputReadSite site;
  if (!IsLookupOfPage(cx, op, &site)) {
    return;
  }
  InputTableReader reader(table, NamesFor(op));
  if (!reader.read(cx)) {
    return;
  }
  const OpInfo info = InfoOf(op);
  char16_t excerpt[kExcerptCopyLimit];
  JS::InputRecord record;
  record.kind = "lookup";
  record.source = info.source;
  record.operation = info.operation;
  record.present = present;
  record.taintSourceMask = mask & kValidAttackerSourceMask;
  record.compareOnlySourceMask = mask & kCompareOnlySourceMask;
  if (record.compareOnlySourceMask != 0u) {
    record.originSite = OriginSiteOf(text);
  }
  SetValue(record, text, excerpt);
  record.taint = &text->taint();
  record.textLength = text->length();
  record.senders = SendersOf(text, mask);
  record.table = &reader;
  record.site = site.filename ? &site : nullptr;
  JS::ReportInputRecord(cx, record);
}
