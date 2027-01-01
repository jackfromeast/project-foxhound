/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*-
 * vim: set ts=8 sts=2 et sw=2 tw=80:
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "vm/InputObject.h"

#include <algorithm>
#include <iterator>
#include <memory>
#include <string>
#include <tuple>
#include <utility>

#include "builtin/MapObject.h"
#include "gc/Zone.h"
#include "js/friend/TaintInputReport.h"
#include "js/StableStringChars.h"
#include "js/Wrapper.h"
#include "proxy/Proxy.h"
#include "proxy/ScriptedProxyHandler.h"
#include "vm/GlobalObject.h"
#include "vm/JSContext.h"
#include "vm/PlainObject.h"
#include "vm/ProxyObject.h"
#include "vm/Realm.h"
#include "vm/Runtime.h"

#include "vm/JSObject-inl.h"
#include "vm/NativeObject-inl.h"
#include "vm/WeakObjectTable-inl.h"

using namespace js;

const char* js::InputMarkViaName(InputMarkVia via) {
  switch (via) {
    case InputMarkVia::Key:
      return "key";
    case InputMarkVia::Value:
      return "value";
    case InputMarkVia::JsonParse:
      return "json";
    case InputMarkVia::ObjectAssign:
      return "assign";
    case InputMarkVia::Spread:
      return "spread";
    case InputMarkVia::MessageEvent:
      return "message";
    case InputMarkVia::Clone:
      return "clone";
    case InputMarkVia::MapKey:
    case InputMarkVia::MapValue:
      return "map";
    case InputMarkVia::SetValue:
    case InputMarkVia::SetCopy:
      return "set";
    case InputMarkVia::Proto:
      return "proto";
  }
  return "key";
}

template class js::WeakObjectTable<InputObjectMetadata>;

bool js::IsMarkableInputObject(const JSObject* obj) {
  if (!obj) {
    return false;
  }
  if (!obj->is<PlainObject>() && !obj->is<MapObject>() &&
      !obj->is<SetObject>()) {
    return false;
  }
  if (obj->hasFlag(ObjectFlag::IsUsedAsPrototype) &&
      !obj->hasFlag(ObjectFlag::IsInputObject)) {
    return false;
  }
  if (obj->is<PlainObject>() &&
      obj->nonCCWGlobal().maybeGetPrototype(JSProto_Object) == obj) {
    return false;
  }
  return true;
}

JSObject* js::UnwrapInputObjectSource(JSObject* src) {
  JSObject* cur = src;
  for (unsigned depth = 0; depth < 8 && cur; depth++) {
    JSObject* unwrapped = CheckedUnwrapStatic(cur);
    if (!unwrapped) {
      return nullptr;
    }
    cur = unwrapped;
    if (!IsScriptedProxy(cur)) {
      return cur;
    }
    JSObject* target = cur->as<ProxyObject>().target();
    if (!target || target->compartment() != cur->compartment()) {
      return cur;
    }
    cur = target;
  }
  return cur;
}

InputNameText InputNameText::of(const JSLinearString* name) {
  return {name->isAtom() ? name->asAtom().hash() : HashStringChars(name),
          uint32_t(name->length())};
}

InputNameText InputNameText::of(PropertyKey id) {
  if (id.isAtom()) {
    return of(id.toAtom());
  }
  MOZ_ASSERT(id.isInt());
  Int32ToCStringBuf buffer;
  size_t length;
  const char* chars = Int32ToCString(&buffer, id.toInt(), &length);
  return {mozilla::HashString(chars, length), uint32_t(length)};
}

static uint32_t SourcesOf(const TaintFlow& flow) {
  const TaintNode* head = flow.head();
  return head ? head->attackerSourceMask() : 0u;
}

static uint8_t SenderOf(const TaintFlow& flow) {
  const TaintNode* head = flow.head();
  return head ? head->sender() : 0;
}

mozilla::Maybe<uint32_t> InputNames::noteInput(const TaintFlow& flow) {
  const uint32_t sources = SourcesOf(flow);
  for (uint32_t i = 0; i < inputs_.length(); i++) {
    if (SourcesOf(inputs_[i]) == sources) {
      return mozilla::Some(i);
    }
  }
  if (inputs_.length() == MaxInputs || !inputs_.append(flow)) {
    return mozilla::Nothing();
  }
  sources_ |= sources;
  return mozilla::Some(uint32_t(inputs_.length() - 1));
}

bool InputNames::addPart(size_t firstPart, uint32_t begin, uint32_t end,
                         const TaintFlow& flow) {
  const mozilla::Maybe<uint32_t> input = noteInput(flow);
  if (!input) {
    return false;
  }
  if (parts_.length() == firstPart) {
    return parts_.append(Part{begin, end, *input});
  }
  Part& last = parts_.back();
  if (last.end == begin && last.input == *input) {
    last.end = end;
    return true;
  }
  if (parts_.length() - firstPart < MaxParts) {
    return parts_.append(Part{begin, end, *input});
  }
  last.end = end;
  // No record shows a secret, so its flow counts most.
  if ((SourcesOf(flow) & kSecretAttackerSourceMask) != 0u) {
    last.input = *input;
  }
  return true;
}

bool InputNames::add(const InputNameText& name, const StringTaint& taint) {
  remove(name);
  return append(name, taint);
}

bool InputNames::append(const InputNameText& name, const StringTaint& taint) {
  const size_t firstPart = parts_.length();
  bool fits = names_.length() < MaxNames;
  for (const TaintRange& range : taint) {
    const uint32_t end = std::min(range.end(), name.length);
    if (SourcesOf(range.flow()) != 0u && range.begin() < end) {
      fits = fits && addPart(firstPart, range.begin(), end, range.flow());
    }
  }
  const size_t count = parts_.length() - firstPart;
  if (fits && (count == 0 || names_.append(Name{name, uint32_t(firstPart),
                                                uint32_t(count)}))) {
    return true;
  }
  parts_.shrinkTo(firstPart);
  return false;
}

bool InputNames::add(const InputNames& more) {
  for (const Name& name : more.names_) {
    SafeStringTaint taint;
    for (const Part& part : more.partsOf(name)) {
      taint.append(TaintRange(part.begin, part.end, more.inputs_[part.input]));
    }
    if (!add(name.text, taint)) {
      return false;
    }
  }
  return true;
}

bool InputNames::appendAll(mozilla::Span<const InputNameText> names,
                           const TaintFlow& flow) {
  const mozilla::Maybe<uint32_t> input = noteInput(flow);
  if (!input || names.size() > MaxNames - names_.length() ||
      !names_.reserve(names_.length() + names.size()) ||
      !parts_.reserve(parts_.length() + names.size())) {
    return false;
  }
  for (const InputNameText& name : names) {
    names_.infallibleAppend(Name{name, uint32_t(parts_.length()), 1});
    parts_.infallibleAppend(Part{0, name.length, *input});
  }
  return true;
}

void InputNames::remove(const InputNameText& name) {
  const Name* found = find(name);
  if (!found) {
    return;
  }
  const Name removed = *found;
  names_.erase(names_.begin() + (found - names_.begin()));
  Part* parts = parts_.begin() + removed.firstPart;
  parts_.erase(parts, parts + removed.partCount);
  for (Name& other : names_) {
    if (other.firstPart > removed.firstPart) {
      other.firstPart -= removed.partCount;
    }
  }
}

RefPtr<InputNames> InputNames::someOf(const InputNames& names,
                                      const Places& wanted) {
  RefPtr<InputNames> some = js_new<InputNames>();
  if (!some || !some->inputs_.appendAll(names.inputs_)) {
    return nullptr;
  }
  some->sources_ = names.sources_;
  for (size_t i = 0; i < names.names_.length(); i++) {
    if (!wanted[i]) {
      continue;
    }
    const Name& name = names.names_[i];
    const mozilla::Span<const Part> parts = names.partsOf(name);
    if (!some->names_.append(
            Name{name.text, uint32_t(some->parts_.length()), name.partCount}) ||
        !some->parts_.append(parts.data(), parts.size())) {
      return nullptr;
    }
  }
  return some;
}

RefPtr<InputNames> InputNames::of(const InputNameText& name,
                                  const StringTaint& taint) {
  RefPtr<InputNames> names = js_new<InputNames>();
  if (!names || !names->add(name, taint) || names->names_.empty()) {
    return nullptr;
  }
  return names;
}

InputNames* InputNames::writable(RefPtr<InputNames>& names) {
  if (!names) {
    names = js_new<InputNames>();
  } else if (!names->hasOneRef()) {
    RefPtr<InputNames> own = js_new<InputNames>();
    if (own) {
      own->sources_ = names->sources_;
      if (!own->inputs_.appendAll(names->inputs_) ||
          !own->names_.appendAll(names->names_) ||
          !own->parts_.appendAll(names->parts_)) {
        own = nullptr;
      }
    }
    names = std::move(own);
  }
  return names.get();
}

const InputNames::Name* InputNames::find(const InputNameText& name) const {
  for (const Name& other : names_) {
    if (other.text == name) {
      return &other;
    }
  }
  return nullptr;
}

const TaintFlow& InputNames::flow() const {
  for (const TaintFlow& flow : inputs_) {
    if ((SourcesOf(flow) & kSecretAttackerSourceMask) != 0u) {
      return flow;
    }
  }
  return inputs_[0];
}

void InputObjectMetadata::preferSecret(const TaintFlow& flow) {
  if ((SourcesOf(flow) & kSecretAttackerSourceMask) != 0u &&
      (SourcesOf(representativeFlow) & kSecretAttackerSourceMask) == 0u) {
    representativeFlow = flow;
  }
}

void InputObjectMetadata::addFlow(const TaintFlow& flow, bool ofKey,
                                  bool ofEveryKey) {
  taintSourceMask |= SourcesOf(flow);
  if (ofKey && !hasInputKey) {
    wholeStep = ofEveryKey ? flow.numberOfLastStep() : 0;
    sender = wholeStep != 0 ? SenderOf(flow) : 0;
  } else if (ofKey && wholeStep != 0 && flow != representativeFlow &&
             flow.numberOfLastStep() != wholeStep) {
    wholeStep = 0;
    sender = 0;
  }
  // That of the keys counts most, and among these that of each key. Of equal
  // ones the first counts.
  const auto rank = [](bool ofKey, bool ofEveryKey) {
    return ofEveryKey ? 2 : ofKey ? 1 : 0;
  };
  const int had = rank(hasInputKey, isEveryKeyInput);
  const int gets = rank(ofKey, ofEveryKey);
  if (gets > had || !representativeFlow.head()) {
    representativeFlow = flow;
  } else if (gets == had || areNamesFull) {
    preferSecret(flow);
  }
  hasInputKey |= ofKey;
  isEveryKeyInput |= ofEveryKey;
}

bool InputObjectMetadata::needsNames(uint32_t sources) const {
  return !areNamesFull &&
         (!isEveryKeyInput || (sources & ~SourcesOf(representativeFlow)) != 0u);
}

void InputObjectMetadata::forgetKeys() {
  isEveryKeyInput = false;
  areNamesFull = false;
  wholeStep = 0;
  sender = 0;
  names = nullptr;
}

void InputObjectMetadata::dropNames(JS::Zone* zone) {
  // Too many marks are better than too few.
  isEveryKeyInput = true;
  areNamesFull = true;
  if (names) {
    preferSecret(names->flow());
  }
  names = nullptr;
  zone->noteFullInputNames();
}

void InputObjectMetadata::addKey(JS::Zone* zone, const InputNameText& key,
                                 const StringTaint& taint, bool isNew) {
  TaintFlow flow;
  const uint32_t sources = CollectAttackerSourceMask(taint, &flow);
  if (isNew && needsNames(sources)) {
    InputNames* own = InputNames::writable(names);
    if (!own || !own->add(key, taint)) {
      dropNames(zone);
    }
  }
  // Behind that, since a secret counts most when there is no room.
  addFlow(flow, true, false);
  taintSourceMask |= sources;
}

void InputObjectMetadata::addValue(const StringTaint& taint) {
  TaintFlow flow;
  const uint32_t sources = CollectAttackerSourceMask(taint, &flow);
  if (sources != 0u) {
    addFlow(flow, false, false);
    taintSourceMask |= sources;
  }
}

void InputObjectMetadata::add(JS::Zone* zone, const InputObjectMetadata& more) {
  auto whole = std::make_pair(wholeStep, sender);
  if (more.hasInputKey && wholeStep != more.wholeStep) {
    whole = hasInputKey ? std::make_pair(uint32_t(0), uint8_t(0))
                        : std::make_pair(more.wholeStep, more.sender);
  }
  addFlow(more.representativeFlow, more.hasInputKey, more.isEveryKeyInput);
  std::tie(wholeStep, sender) = whole;
  taintSourceMask |= more.taintSourceMask;
  if (!flowOfNumbers.head()) {
    flowOfNumbers = more.flowOfNumbers;
  }
  if (!more.names || names == more.names) {
    return;
  }
  if (needsNames(more.names->sources())) {
    if (!names) {
      names = more.names;
      return;
    }
    InputNames* own = InputNames::writable(names);
    if (!own || !own->add(*more.names)) {
      dropNames(zone);
    }
  }
  if (areNamesFull) {
    preferSecret(more.names->flow());
  }
}

static TaintFlow FlowOfMark(const InputObjectMetadata& meta) {
  return meta.representativeFlow.head()
             ? meta.representativeFlow
             : SyntheticFlowForAttackerMask(meta.taintSourceMask);
}

InputNameTaints::InputNameTaints(JS::Zone* zone,
                                 const InputObjectMetadata& meta,
                                 const char* operation, bool knownOnly)
    : names_(meta.names), operation_(operation) {
  if (meta.isEveryKeyInput && !knownOnly) {
    everyName_.flow = FlowOfMark(meta);
  }
  if (names_) {
    for (const TaintFlow& flow : names_->inputs()) {
      if (!inputs_.append(ListedFlow{flow})) {
        // Too many marks are better than too few.
        everyName_.flow = names_->flow();
        names_ = nullptr;
        zone->noteFullInputNames();
        break;
      }
    }
  }
}

const TaintFlow& InputNameTaints::listed(ListedFlow& listed) {
  if (!listed.hasStep && operation_) {
    if (!step_) {
      step_ = std::make_shared<const TaintOperation>(operation_);
    }
    listed.flow.extend(step_);
    listed.hasStep = true;
  }
  return listed.flow;
}

SafeStringTaint InputNameTaints::taintOf(const InputNameText& name) {
  SafeStringTaint taint;
  if (const InputNames::Name* known = names_ ? names_->find(name) : nullptr) {
    for (const InputNames::Part& part : names_->partsOf(*known)) {
      taint.append(
          TaintRange(part.begin, part.end, listed(inputs_[part.input])));
    }
  } else if (everyName_.flow.head() && name.length != 0) {
    taint.append(TaintRange(0, name.length, listed(everyName_)));
  }
  return taint;
}

// Whether a mark says that an attacker can have chosen a key. A copy has the
// keys of its source (PropagateInputObjectMark).
static bool IsOfInputKey(InputMarkVia via) {
  switch (via) {
    case InputMarkVia::Key:
    case InputMarkVia::MessageEvent:
    case InputMarkVia::Clone:
    case InputMarkVia::MapKey:
    case InputMarkVia::SetValue:
      return true;
    default:
      return false;
  }
}

// Whether |zone| has room for one more marked object. An object can be a query
// when an attacker can have chosen a key of it now, or when a server wrote back
// a value of it.
static bool HasRoomForMark(JS::Zone* zone, uint32_t sources, bool ofKey) {
  const bool canBeQuery =
      (ofKey && (sources & ~kStoredAttackerSourceMask) != 0u) ||
      (sources & kReflectionSourceMask) != 0u;
  return zone->inputObjectMetadata().count() <
         (canBeQuery ? kMaxInputKeyObjectsPerZone : kMaxMarkedObjectsPerZone);
}

bool js::MarkInputObject(JSContext* cx, HandleObject obj,
                         InputObjectMetadata&& mark) {
  if (!InputObjectsEnabled() || mark.taintSourceMask == 0u) {
    return true;
  }
  MOZ_ASSERT(cx->compartment() == obj->compartment());
  if (!IsMarkableInputObject(obj)) {
    return true;
  }
  if (obj->nonCCWRealm()->isSystem()) {
    return true;
  }

  JS::Zone* zone = obj->zone();
  InputObjectMetadataMap& table = zone->inputObjectMetadata();
  const bool wasMarked = obj->hasFlag(ObjectFlag::IsInputObject);
  if (InputObjectMetadata* entry = wasMarked ? table.lookup(obj) : nullptr) {
    entry->add(zone, mark);
    if (mark.via == InputMarkVia::MessageEvent) {
      // All of it came with this message, also what the sender had marked.
      entry->wholeStep = mark.wholeStep;
      entry->sender = mark.sender;
    }
    return true;
  }
  if (!HasRoomForMark(zone, mark.taintSourceMask, mark.hasInputKey)) {
    zone->noteDroppedZoneMark();
    return true;
  }
  if (mark.markId == 0) {
    mark.markId = cx->runtime()->nextInputObjectMarkId();
  }
  if (!table.put(obj, std::move(mark))) {
    ReportOutOfMemory(cx);
    return false;
  }
  if (!wasMarked && !JSObject::setFlag(cx, obj, ObjectFlag::IsInputObject)) {
    table.remove(obj);
    return false;
  }
  return true;
}

bool js::MaybeMarkInputObject(JSContext* cx, HandleObject obj,
                              uint32_t attackerSourceMask,
                              const TaintFlow& flow, InputMarkVia via) {
  InputObjectMetadata mark;
  mark.taintSourceMask = attackerSourceMask;
  mark.via = via;
  mark.hasInputKey = mark.isEveryKeyInput = IsOfInputKey(via);
  mark.wholeStep = mark.isEveryKeyInput ? flow.numberOfLastStep() : 0;
  mark.sender = mark.wholeStep != 0 ? SenderOf(flow) : 0;
  mark.representativeFlow = flow;
  return MarkInputObject(cx, obj, std::move(mark));
}

// Whether |obj| has |id| as a name of its own. Of an object of the DOM only the
// names that an input wrote are known.
static bool HasOwnName(JSContext* cx, JSObject* obj, PropertyKey id) {
  if (obj->is<ProxyObject>() && !id.isSymbol()) {
    const InputObjectMetadata* meta =
        obj->zone()->inputObjectMetadata().lookup(obj);
    return meta && (!meta->names || meta->names->find(InputNameText::of(id)));
  }
  if (!obj->is<NativeObject>()) {
    return false;
  }
  NativeObject* native = &obj->as<NativeObject>();
  return (id.isInt() && native->containsDenseElement(id.toInt())) ||
         native->contains(cx, id);
}

JSObject* js::ObjectBehindProxy(JSObject* obj) {
  if (MOZ_LIKELY(!IsScriptedProxy(obj))) {
    return obj;
  }
  JSObject* behind = UnwrapInputObjectSource(obj);
  return behind && behind->compartment() == obj->compartment() ? behind : obj;
}

// Notes the text |key|, of which a write makes |id|. A |target| that has a mark
// gets it at once, any other object after the write. Never GCs.
static void NoteKeyOfWrite(JSContext* cx, JSString* key, PropertyKey id,
                           JSObject* target,
                           mozilla::Maybe<InputObjectMetadata>* outMark) {
  const uint32_t sources = CollectAttackerSourceMask(key->taint());
  if (sources == 0u) {
    return;
  }
  const InputNameText name = InputNameText::of(id);
  JS::Zone* zone = key->zone();
  bool isNew = true;
  if (target) {
    target = ObjectBehindProxy(target);
    if (!IsMarkableInputObject(target)) {
      return;
    }
    zone = target->zone();
    isNew = !HasOwnName(cx, target, id);
    const InputObjectMetadata* meta =
        target->hasFlag(ObjectFlag::IsInputObject)
            ? zone->inputObjectMetadata().lookup(target)
            : nullptr;
    if (meta) {
      // An object with too many names tells one flow for each new one.
      const uint32_t known = !isNew ? meta->taintSourceMask
                             : meta->areNamesFull
                                 ? SourcesOf(meta->representativeFlow)
                                 : 0u;
      if (meta->hasInputKey && (sources & ~known) == 0u) {
        return;
      }
    } else if (!HasRoomForMark(zone, sources, true)) {
      zone->noteDroppedZoneMark();
      return;
    }
  }
  outMark->emplace();
  (*outMark)->addKey(zone, name, key->taint(), isNew);
}

bool js::MarkInputObjectOfWrite(JSContext* cx, JSObject* target, PropertyKey id,
                                InputObjectMetadata&& mark) {
  RootedObject owner(cx, ObjectBehindProxy(target));
  if (!HasOwnName(cx, owner, id)) {
    // A trap can have done anything else with the name.
    if (owner != target) {
      return true;
    }
    // A setter has the value, or a name of a prototype kept it away.
    mark.forgetKeys();
  }
  return MarkInputObject(cx, owner, std::move(mark));
}

void js::AccumulateInputKey(JSContext* cx, JSString* key, bool isNew,
                            mozilla::Maybe<InputObjectMetadata>* mark) {
  const JSLinearString* linear = key->ensureLinear(nullptr);
  if (!linear || CollectAttackerSourceMask(key->taint()) == 0u) {
    return;
  }
  if (!*mark) {
    mark->emplace();
  }
  (*mark)->addKey(cx->zone(), InputNameText::of(linear), key->taint(), isNew);
}

void js::AccumulateInputValue(JSString* value,
                              mozilla::Maybe<InputObjectMetadata>* mark) {
  if (CollectAttackerSourceMask(value->taint()) == 0u) {
    return;
  }
  if (!*mark) {
    mark->emplace();
  }
  (*mark)->addValue(value->taint());
}

// Whether |obj| has the two names of the result of an iterator and no other.
static bool IsIteratorResult(JSContext* cx, JSObject* obj) {
  if (!obj->is<PlainObject>()) {
    return false;
  }
  NativeShape* shape = obj->as<PlainObject>().shape();
  if (shape->isDictionary() || shape->propMapLength() != 2 ||
      shape->propMap()->hasPrevious()) {
    return false;
  }
  ShapePropertyIter<NoGC> iter(shape);
  const PropertyKey last = iter->key();
  iter++;
  const PropertyKey first = iter->key();
  const PropertyKey value = NameToId(cx->names().value);
  const PropertyKey done = NameToId(cx->names().done);
  return (first == value && last == done) || (first == done && last == value);
}

bool js::MaybeMarkInputObjectFromStringSlow(JSContext* cx, HandleObject obj,
                                            JSString* str, InputMarkVia via,
                                            bool isNewKey) {
  if (!IsMarkableInputObject(obj)) {
    return true;
  }
  // A loop over a tainted text makes one for each character. Code asks it for
  // these two names only, so a mark would tell nothing.
  if (via == InputMarkVia::Value && IsIteratorResult(cx, obj)) {
    return true;
  }
  if (CollectAttackerSourceMask(str->taint()) == 0u) {
    return true;
  }
  InputObjectMetadata mark;
  mark.via = via;
  if (IsOfInputKey(via)) {
    JSLinearString* key = str->ensureLinear(cx);
    if (!key) {
      return false;
    }
    mark.addKey(obj->zone(), InputNameText::of(key), str->taint(), isNewKey);
  } else {
    mark.addValue(str->taint());
  }
  return MarkInputObject(cx, obj, std::move(mark));
}

void js::ForgetInputKey(JSObject* obj, const Value& key) {
  InputObjectMetadata* meta = obj->zone()->inputObjectMetadata().lookup(obj);
  if (!meta || !meta->names || !key.isString()) {
    return;
  }
  const InputNameText name = InputNameText::of(&key.toString()->asLinear());
  if (!meta->names->find(name)) {
    return;
  }
  if (InputNames* own = InputNames::writable(meta->names)) {
    own->remove(name);
  } else {
    meta->isEveryKeyInput = true;
  }
}

void js::ForgetInputKeys(JSObject* obj) {
  if (InputObjectMetadata* meta =
          obj->zone()->inputObjectMetadata().lookup(obj)) {
    meta->forgetKeys();
  }
}

// The mark of the object that |src| is or stands for.
static const InputObjectMetadata* FindMarkOfSource(JSObject* src) {
  JSObject* unwrapped = UnwrapInputObjectSource(src);
  if (!unwrapped || !unwrapped->hasFlag(ObjectFlag::IsInputObject)) {
    return nullptr;
  }
  const InputObjectMetadata* meta =
      unwrapped->zone()->inputObjectMetadata().lookup(unwrapped);
  return meta && meta->taintSourceMask != 0u ? meta : nullptr;
}

// Marks |dst| like the object that |mark| is of.
static bool MarkAsSource(JSContext* cx, HandleObject dst,
                         const InputObjectMetadata& mark, InputMarkVia via,
                         bool adoptSourceIdentity) {
  InputObjectMetadata copy = mark;
  copy.via = via;
  if (!MarkInputObject(cx, dst, std::move(copy))) {
    return false;
  }
  if (adoptSourceIdentity) {
    if (InputObjectMetadata* dstMeta =
            dst->zone()->inputObjectMetadata().lookup(dst)) {
      dstMeta->markId = mark.markId;
      dstMeta->via = via;
    }
  }
  return true;
}

bool js::PropagateInputObjectMark(JSContext* cx, HandleObject dst,
                                  HandleObject src, InputMarkVia via,
                                  bool adoptSourceIdentity, bool withNames) {
  if (MOZ_LIKELY(!InputObjectsEnabled()) || !dst || !src) {
    return true;
  }
  const InputObjectMetadata* meta = FindMarkOfSource(src);
  if (!meta) {
    return true;
  }
  InputObjectMetadata mark = *meta;
  if (!withNames) {
    mark.forgetKeys();
  }
  return MarkAsSource(cx, dst, mark, via, adoptSourceIdentity);
}

// Finds the names of an object in a list in the same time for a long one.
class PlacesOfInputNames {
 public:
  explicit PlacesOfInputNames(const InputNames* names) {
    if (names) {
      names_ = names->names();
      for (size_t i = 0; i < names_.size(); i++) {
        places_[slotOf(names_[i].text)] = i + 1;
      }
    }
  }

  mozilla::Maybe<size_t> find(const InputNameText& name) const {
    const size_t place = places_[slotOf(name)];
    return place != 0 ? mozilla::Some(place - 1) : mozilla::Nothing();
  }

 private:
  static constexpr size_t Slots = 2 * InputNames::MaxNames;

  // The slot of |name|, which is free when the list does not have it.
  size_t slotOf(const InputNameText& name) const {
    size_t slot = mozilla::ScrambleHashCode(name.hash) % Slots;
    while (places_[slot] != 0 && !(names_[places_[slot] - 1].text == name)) {
      slot = (slot + 1) % Slots;
    }
    return slot;
  }

  mozilla::Span<const InputNames::Name> names_;
  // Behind the place of each name in |names_|, or 0.
  uint16_t places_[Slots] = {};
};

void InputMarkOfCopy::find(JSContext* cx, JSObject* dst, JSObject* src,
                           JSObject* excluded) {
  const InputObjectMetadata* meta = FindMarkOfSource(src);
  if (!meta) {
    return;
  }
  mark_.emplace(*meta);
  dstWasMarked_ = dst->hasFlag(ObjectFlag::IsInputObject);
  if (meta->hasInputKey && dst->is<PlainObject>()) {
    takeNames(cx, dst, &UnwrapInputObjectSource(src)->as<NativeObject>(),
              excluded);
  }
}

bool InputMarkOfCopy::hasAllNamesInOrder(NativeObject* src,
                                         const InputNames& names) {
  size_t left = names.names().size();
  // From the last name to the first.
  for (ShapePropertyIter<NoGC> iter(src->shape()); !iter.done() && left != 0;
       iter++) {
    if (!iter->key().isSymbol() && iter->enumerable() &&
        InputNameText::of(iter->key()) == names.names()[left - 1].text) {
      left--;
    }
  }
  return left == 0;
}

void InputMarkOfCopy::takeNames(JSContext* cx, JSObject* dst, NativeObject* src,
                                JSObject* excluded) {
  const RefPtr<InputNames> known = mark_->names;
  const TaintFlow everyKey =
      mark_->isEveryKeyInput ? FlowOfMark(*mark_) : TaintFlow();
  mark_->forgetKeys();
  if (!known && !everyKey.head()) {
    return;
  }
  // Copies with the same names share the list, such as those of a state that
  // the page copies for each change.
  const NativeObject& target = dst->as<NativeObject>();
  if (!everyKey.head() && !excluded && target.empty() &&
      target.getDenseInitializedLength() == 0 &&
      hasAllNamesInOrder(src, *known)) {
    mark_->names = known;
    mark_->preferSecret(known->flow());
    return;
  }
  const PlacesOfInputNames places(known.get());
  InputNames::Places taken;
  Vector<InputNameText, 8, SystemAllocPolicy> others;
  bool fits = true;
  const auto take = [&](PropertyKey id) {
    if (id.isSymbol() || !fits) {
      return;
    }
    const InputNameText name = InputNameText::of(id);
    const mozilla::Maybe<size_t> place = places.find(name);
    if ((!place && !everyKey.head()) || HasOwnName(cx, dst, id) ||
        (excluded && HasOwnName(cx, excluded, id))) {
      return;
    }
    if (place) {
      taken.set(*place);
    } else if (name.length != 0) {
      fits = others.length() < InputNames::MaxNames && others.append(name);
    }
  };
  for (uint32_t i = 0; i < src->getDenseInitializedLength(); i++) {
    if (src->containsDenseElement(i)) {
      take(PropertyKey::Int(i));
    }
  }
  for (ShapePropertyIter<NoGC> iter(src->shape()); !iter.done(); iter++) {
    if (iter->enumerable()) {
      take(iter->key());
    }
  }

  if (taken.any()) {
    mark_->names = taken.count() == known->names().size()
                       ? known
                       : InputNames::someOf(*known, taken);
    fits = fits && mark_->names;
  }
  if (fits && !others.empty()) {
    InputNames* own = InputNames::writable(mark_->names);
    fits = own && own->appendAll({others.begin(), others.length()}, everyKey);
  }
  if (!fits) {
    mark_->names = known;
    mark_->dropNames(dst->zone());
  } else if (mark_->names) {
    mark_->preferSecret(mark_->names->flow());
  }
}

bool InputMarkOfCopy::finishSlow(JSContext* cx, HandleObject dst,
                                 InputMarkVia via) const {
  return MarkAsSource(cx, dst, *mark_, via, !dstWasMarked_);
}

TaintFlow js::SyntheticFlowForAttackerMask(uint32_t mask) {
  uint32_t valid = mask & kValidAttackerSourceMask;
  if (valid == 0u) {
    return TaintFlow();
  }
  uint32_t preferred = valid & kSecretAttackerSourceMask;
  uint32_t pick = preferred ? preferred : valid;
  for (size_t i = 0; i < std::size(kAttackerSources); i++) {
    if ((pick & (uint32_t{1} << i)) != 0u) {
      std::string name(kAttackerSources[i]);
      TaintOperation op(name.c_str());
      op.setSource();
      op.forgetNumber();
      return TaintFlow(op);
    }
  }
  return TaintFlow();
}

bool js::HasInputKey(JSObject* obj) {
  const InputObjectMetadata* meta =
      obj->zone()->inputObjectMetadata().lookup(obj);
  return meta && meta->hasInputKey;
}

// The mark of |obj|, if an attacker can have chosen a name.
static const InputObjectMetadata* FindInputKeyMark(JSObject* obj) {
  if (MOZ_LIKELY(!InputObjectsEnabled()) || !obj) {
    return nullptr;
  }
  // An object of the DOM has only the names of its last list there, and no flag.
  JSObject* unwrapped = UnwrapInputObjectSource(obj);
  if (!unwrapped || (!unwrapped->hasFlag(ObjectFlag::IsInputObject) &&
                     !unwrapped->is<ProxyObject>())) {
    return nullptr;
  }
  const InputObjectMetadata* meta =
      unwrapped->zone()->inputObjectMetadata().lookup(unwrapped);
  return meta && meta->hasInputKey && meta->taintSourceMask != 0u ? meta
                                                                  : nullptr;
}

bool js::LookupFlowOfEveryKey(JSObject* obj, TaintFlow* outFlow) {
  const InputObjectMetadata* meta = FindInputKeyMark(obj);
  if (meta && meta->isEveryKeyInput) {
    *outFlow = FlowOfMark(*meta);
  }
  return outFlow->head() != nullptr;
}

bool js::LookupInputNames(JSObject* obj,
                          mozilla::Maybe<InputNameTaints>* outTaints,
                          const char* operation, bool knownOnly) {
  const InputObjectMetadata* meta = FindInputKeyMark(obj);
  if (meta && (meta->names || (meta->isEveryKeyInput && !knownOnly))) {
    outTaints->emplace(obj->zone(), *meta, operation, knownOnly);
  }
  return outTaints->isSome();
}

void InputNamesOfListing::find(JSObject* obj, bool ofOwnNames,
                               mozilla::Maybe<InputNamesOfListing>* out) {
  JSObject* source = UnwrapInputObjectSource(obj);
  if (source && (source->is<ProxyObject>() ? !!FindInputKeyMark(source)
                 : ofOwnNames ? source->hasFlag(ObjectFlag::IsInputObject)
                              : HasInputObjectOnProtoChain(source))) {
    out->emplace(ofOwnNames);
  }
}

SafeStringTaint InputNamesOfListing::taintOf(JSContext* cx, JSObject* obj,
                                             PropertyKey id) {
  size_t depth = 0;
  for (JSObject* cur = UnwrapInputObjectSource(obj); cur;
       cur = cur->staticPrototype(), depth++) {
    if (HasOwnName(cx, cur, id)) {
      if (depth != depth_) {
        depth_ = depth;
        taints_.reset();
        LookupInputNames(cur, &taints_,
                         ofOwnNames_ ? "Object.keys" : "for...in");
      }
      return taints_ ? taints_->taintOf(InputNameText::of(id))
                     : SafeStringTaint();
    }
    if (ofOwnNames_ || cur->hasDynamicPrototype()) {
      break;
    }
  }
  return SafeStringTaint();
}

bool js::LookupCookieFlow(JSObject* obj, TaintFlow* outFlow) {
  if (MOZ_LIKELY(!InputObjectsEnabled())) {
    return false;
  }
  JSObject* unwrapped = UnwrapInputObjectSource(obj);
  if (!unwrapped || !unwrapped->hasFlag(ObjectFlag::IsInputObject)) {
    return false;
  }
  const InputObjectMetadata* meta =
      unwrapped->zone()->inputObjectMetadata().lookup(unwrapped);
  if (!meta || (meta->taintSourceMask & kSecretAttackerSourceMask) == 0u) {
    return false;
  }
  if (meta->flowOfNumbers.head()) {
    *outFlow = meta->flowOfNumbers;
    return true;
  }
  // The flow of the mark can be that of a key out of another source.
  const TaintNode* head = meta->representativeFlow.head();
  *outFlow = head && (head->attackerSourceMask() & kSecretAttackerSourceMask)
                 ? meta->representativeFlow
                 : SyntheticFlowForAttackerMask(meta->taintSourceMask);
  return false;
}

JSLinearString* js::NameWithTaint(JSContext* cx, Handle<JSLinearString*> name,
                                  const StringTaint& taint, gc::Heap heap) {
  if (!taint.hasTaint()) {
    return name;
  }
  JS::AutoStableStringChars stableChars(cx);
  if (!stableChars.init(cx, name)) {
    return nullptr;
  }
  JSLinearString* copy = nullptr;
  if (stableChars.isLatin1()) {
    copy = NewStringCopyN<CanGC>(cx, stableChars.latin1Chars(),
                                 stableChars.length(), heap);
  } else {
    copy = NewStringCopyN<CanGC>(cx, stableChars.twoByteChars(),
                                 stableChars.length(), heap);
  }
  if (!copy) {
    return nullptr;
  }
  MOZ_ASSERT(!copy->isAtom());
  copy->setTaint(cx, taint);
  return copy;
}

bool js::AddTaintOfName(JSContext* cx, MutableHandleValue name,
                        InputNameTaints& taints) {
  if (!name.isString()) {
    return true;
  }
  Rooted<JSLinearString*> text(cx, name.toString()->ensureLinear(cx));
  if (!text) {
    return false;
  }
  JSLinearString* copy =
      NameWithTaint(cx, text, taints.taintOf(InputNameText::of(text)));
  if (!copy) {
    return false;
  }
  name.setString(copy);
  return true;
}

bool JS::HasInputNames(JSObject* obj) { return !!FindInputKeyMark(obj); }

bool JS::AddTaintOfInputName(JSContext* cx, HandleObject obj, HandleId id,
                             MutableHandleValue name) {
  mozilla::Maybe<InputNameTaints> taints;
  if (id.isSymbol() || !LookupInputNames(obj, &taints, nullptr)) {
    return true;
  }
  JSString* text = IdToString(cx, id);
  if (!text) {
    return false;
  }
  name.setString(text);
  return AddTaintOfName(cx, name, *taints);
}

void JS::ForgetInputNamesOfProxy(JSObject* proxy) {
  if (MOZ_UNLIKELY(InputObjectsEnabled())) {
    proxy->zone()->inputObjectMetadata().remove(proxy);
  }
}

bool JS::NoteInputNameOfProxy(JSContext* cx, HandleObject proxy,
                              HandleString name) {
  MOZ_ASSERT(proxy->is<ProxyObject>());
  JSLinearString* text = name->ensureLinear(cx);
  if (!text) {
    return false;
  }
  const uint32_t sources = CollectAttackerSourceMask(text->taint());
  if (!InputObjectsEnabled() || sources == 0u) {
    return true;
  }
  JS::Zone* zone = proxy->zone();
  InputObjectMetadataMap& table = zone->inputObjectMetadata();
  if (!table.lookup(proxy)) {
    if (!HasRoomForMark(zone, sources, true)) {
      zone->noteDroppedZoneMark();
      return true;
    }
    if (!table.put(proxy, InputObjectMetadata())) {
      ReportOutOfMemory(cx);
      return false;
    }
  }
  table.lookup(proxy)->addKey(zone, InputNameText::of(text), text->taint(),
                              true);
  return true;
}

uint32_t JS::TakeDroppedZoneMarkCount(JS::Zone* zone) {
  if (!zone) {
    return 0;
  }
  return zone->takeDroppedZoneMarkCount();
}

uint32_t JS::TakeFullInputNamesCount(JS::Zone* zone) {
  return zone ? zone->takeFullInputNamesCount() : 0;
}

bool js::ToPropertyKeyOfWrite(JSContext* cx, HandleValue argument,
                              HandleObject target, MutableHandleId id,
                              mozilla::Maybe<InputObjectMetadata>* outMark) {
  if (MOZ_LIKELY(!InputObjectsEnabled() || !CanBeInputKey(argument))) {
    return ToPropertyKey(cx, argument, id);
  }
  RootedValue key(cx, argument);
  if (key.isObject()) {
    if (!ToPrimitiveSlow(cx, JSTYPE_STRING, &key)) {
      return false;
    }
    AutoKeyOfTraps::noteText(cx, argument, key);
  }
  if (!PrimitiveValueToId<CanGC>(cx, key, id)) {
    return false;
  }
  if (IsTaintedText(key)) {
    NoteKeyOfWrite(cx, key.toString(), id, target, outMark);
  }
  return true;
}
