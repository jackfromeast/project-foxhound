/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "vm/InputCompare.h"

#include <algorithm>
#include <cmath>
#include <cstring>

#include "builtin/Number.h"
#include "js/friend/TaintInputReport.h"
#include "vm/BytecodeUtil.h"
#include "vm/FrameIter.h"
#include "vm/InputObject.h"
#include "vm/InputTable.h"
#include "vm/JSContext.h"
#include "vm/JSFunction.h"
#include "vm/NativeObject.h"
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
constexpr uint32_t kStorageAttackerSourceMask =
    AttackerSourceBit("StorageEvent") | AttackerSourceBit("cookieStore.get") |
    AttackerSourceBit("document.cookie") |
    AttackerSourceBit("localStorage.getItem") |
    AttackerSourceBit("sessionStorage.getItem");
static_assert(AttackerSourceBit("StorageEvent") != 0u &&
                  AttackerSourceBit("cookieStore.get") != 0u &&
                  AttackerSourceBit("document.cookie") != 0u &&
                  AttackerSourceBit("localStorage.getItem") != 0u &&
                  AttackerSourceBit("sessionStorage.getItem") != 0u,
              "storage attacker sources must be in kAttackerSources");

constexpr uint32_t kCompareSourceMask =
    kValidAttackerSourceMask & ~kStorageAttackerSourceMask;

// A string is an input when it carries one of these sources. A needle carries
// no source of SourceMask at all, so a cookie or storage value is never a key,
// with one exception: see NeedleMask.
constexpr uint32_t kInputSourceMask =
    kCompareSourceMask | kCompareOnlySourceMask;

constexpr uint32_t kCookieAttackerSourceMask =
    AttackerSourceBit("cookieStore.get") | AttackerSourceBit("document.cookie");

// kInputSourceMask, and the cookie sources while InputCompareCookies() holds.
uint32_t InputSourceMask() {
  return InputCompareCookies() ? kInputSourceMask | kCookieAttackerSourceMask
                               : kInputSourceMask;
}

// Gecko cuts keys at 256 UTF-16 units and marks the cut, so one more unit is
// copied. Excerpts are cut at 128.
constexpr size_t kKeyCopyLimit = 257;
constexpr size_t kExcerptCopyLimit = 128;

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

// The mask that decides whether a string can be the needle against an input
// with inputMask. A string with only a compare-only source, a message origin,
// is the needle of an attacker input, as it was before the origin carried a
// source: `e.origin !== params.get("parentOrigin")` keys the origin.
uint32_t NeedleMask(uint32_t needleMask, uint32_t inputMask) {
  if (needleMask == kCompareOnlySourceMask &&
      (inputMask & kCompareSourceMask) != 0u) {
    return 0u;
  }
  return needleMask;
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

bool IsPageLevel(JSContext* cx) {
  uint32_t count = 0;
  return WalkSelfHostedFrames(cx, [&count](PropertyName*) { count++; }) &&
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

void Report(JSContext* cx, JSString* haystack, uint32_t haystackMask,
            JSString* needle, bool present, OpInfo info,
            const char* flags = nullptr, const char* needleType = nullptr) {
  char16_t key[kKeyCopyLimit];
  char16_t excerpt[kExcerptCopyLimit];
  size_t keyLength = CopyStringPrefix(needle, key);
  size_t excerptLength = CopyStringPrefix(haystack, excerpt);

  JS::InputRecord record;
  record.kind = "compare";
  record.source = info.source;
  record.operation = info.operation;
  record.flags = flags;
  record.needleType = needleType;
  record.key = key;
  record.keyLength = keyLength;
  record.hasKey = true;
  record.present = present;
  record.taintSourceMask = haystackMask & kValidAttackerSourceMask;
  record.compareOnlySourceMask = haystackMask & kCompareOnlySourceMask;
  record.value = excerpt;
  record.valueLength = excerptLength;
  // Without a context the flattening neither collects nor reports an error.
  if (JSLinearString* linear = haystack->ensureLinear(nullptr)) {
    record.valueHash = HashInputString(linear);
  }
  record.inputTaint = &haystack->taint();
  JS::ReportInputRecord(cx, record);
}

// A symmetric pair: exactly one side carries a source, which must be one
// whose comparisons are recorded. Returns whether it was reported.
bool RecordPair(JSContext* cx, JSString* lhs, JSString* rhs, bool equal,
                InputCompareOp op) {
  if (lhs == rhs || !RecordGateOpen(cx)) {
    return false;
  }
  uint32_t lhsMask = SourceMask(lhs);
  uint32_t rhsMask = SourceMask(rhs);
  if (lhsMask != 0u && rhsMask != 0u) {
    uint32_t lhsAsNeedle = NeedleMask(lhsMask, rhsMask);
    rhsMask = NeedleMask(rhsMask, lhsMask);
    lhsMask = lhsAsNeedle;
  }
  if ((lhsMask != 0u) == (rhsMask != 0u)) {
    return false;
  }
  JSString* haystack = lhsMask != 0u ? lhs : rhs;
  JSString* needle = lhsMask != 0u ? rhs : lhs;
  uint32_t mask = lhsMask | rhsMask;
  if ((mask & InputSourceMask()) == 0u || needle->empty() ||
      !IsPageLevel(cx)) {
    return false;
  }
  Report(cx, haystack, mask, needle, equal, InfoOf(op));
  return true;
}

// The source mask of a directed operation's input, or 0 when the operation is
// not recorded: the input needs a recorded source, and the needle none.
uint32_t DirectedInputMask(JSString* input, JSString* needle) {
  uint32_t mask = SourceMask(input);
  if ((mask & InputSourceMask()) == 0u ||
      (needle && NeedleMask(SourceMask(needle), mask) != 0u)) {
    return 0u;
  }
  return mask;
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
                            bool fromPosition) {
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
          (present || !fromPosition)) {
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

void js::RecordInputCompareArrayElement(JSContext* cx, HandleValue element,
                                        HandleValue searchElement, bool equal,
                                        InputCompareOp op) {
  if (element.isString() && searchElement.isString()) {
    RecordPair(cx, element.toString(), searchElement.toString(), equal, op);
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
                                  InputSearch search, bool fromPosition) {
  if (!MayRecordInputCompareSearch(cx, haystack, needle)) {
    return;
  }
  uint32_t mask = DirectedInputMask(haystack, needle);
  const char* operation = SearchOperation(cx, search, present, fromPosition);
  if (!operation) {
    return;
  }
  Report(cx, haystack, mask, needle, present, {"string", operation});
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
  bool fromPosition =
      args.length() > 1 && args[1].isNumber() && args[1].toNumber() > 0;
  RootedString haystack(cx, args.thisv().toString());
  RootedString needle(cx, args[0].toString());
  RecordInputCompareSearch(cx, haystack, needle, present, search,
                           fromPosition);
}

void js::RecordInputCompareRegExp(JSContext* cx, HandleString input,
                                  Handle<RegExpObject*> regexp, bool matched,
                                  int32_t lastIndex) {
  if (!RecordGateOpen(cx)) {
    return;
  }
  uint32_t mask = DirectedInputMask(input, nullptr);
  // A RegExp's source carries no taint and can be built from a cookie value,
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
  Rooted<JSAtom*> source(cx, regexp->getSource());
  if (!source || source->empty()) {
    return;
  }
  Rooted<JSLinearString*> key(cx, EscapeRegExpPattern(cx, source));
  if (!key) {
    cx->clearPendingException();
    return;
  }
  char flagChars[9];
  FormatFlags(flags, flagChars);
  Report(cx, input, mask, key, matched, {"RegExp", op->operation}, flagChars);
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
      // many. A message origin searched for is the needle of an attacker
      // element.
      bool searchIsNeedle =
          !searchIsInput || NeedleMask(searchMask, SourceMask(element)) == 0u;
      bool skip = !equal && (searchIsNeedle ? recordedMiss : isFull);
      if (!skip && RecordPair(cx, element, search, equal, op)) {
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
  record.valueLength = CopyStringPrefix(text, excerpt);
  record.value = excerpt;
  record.valueHash = HashInputString(text);
  record.table = &reader;
  record.site = site.filename ? &site : nullptr;
  JS::ReportInputRecord(cx, record);
}
