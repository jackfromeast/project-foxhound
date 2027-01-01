/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* vim: set ts=8 sts=4 et sw=4 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
/*
 * Modifications Copyright SAP SE. 2019-2021.  All rights reserved.
 */

#include "Taint.h"

#include <locale>    // wstring_convert
#include <codecvt>   // codecvt_utf8
#include <iostream>  // cout
#include <string>    // stoi and u32string
#include <algorithm>
#include <sstream>  // stringstream
#include <utility>  // exchange

#include "js/AllocationLogging.h"
#include "mozilla/Assertions.h"
#include "mozilla/HashFunctions.h"

#include "json.hpp"

// A browser with assertions counts these objects to find leaks. The counts go
// through the engine, as those of its own objects, since the shell of the engine
// holds this file too and counts nothing.
#ifdef DEBUG
#  define COUNT_CTOR(Class) JS_COUNT_CTOR(Class)
#  define COUNT_DTOR(Class) JS_COUNT_DTOR(Class)
#else
#  define COUNT_CTOR(Class)
#  define COUNT_DTOR(Class)
#endif

#define DEBUG_LINE() std::cout << __PRETTY_FUNCTION__ << std::endl;

TaintLocation::TaintLocation(std::u16string filename, uint32_t line,
                             uint32_t pos, uint32_t next_line,
                             uint32_t next_pos, uint32_t scriptStartLine,
                             uint32_t scriptStartColumn, TaintMd5 scriptHash,
                             std::u16string function)
    : filename_(std::move(filename)),
      line_(line),
      pos_(pos),
      next_line_(next_line),
      next_pos_(next_pos),
      scriptStartLine_(scriptStartLine),
      scriptStartColumn_(scriptStartColumn),
      scriptHash_(scriptHash),
      function_(std::move(function)) {}

TaintLocation::TaintLocation()
    : filename_(),
      line_(0),
      pos_(0),
      next_line_(0),
      next_pos_(0),
      scriptStartLine_(0),
      scriptStartColumn_(0),
      scriptHash_({0}),
      function_() {}

uint64_t NextTaintNumber() {
  static std::atomic<uint64_t> next{1};
  return next.fetch_add(1, std::memory_order_relaxed);
}

// A process that lives long enough to need more says no number rather than one
// that was there before.
uint32_t TaintOperation::NumberOfStep() {
  const uint64_t number = NextTaintNumber();
  return number <= UINT32_MAX ? uint32_t(number) : 0;
}

TaintOperation::TaintOperation(const char* name, TaintLocation location,
                               std::initializer_list<std::u16string> args)
    : name_(name), arguments_(args), location_(std::move(location)) {}

TaintOperation::TaintOperation(const char* name, TaintLocation location,
                               std::vector<std::u16string> args)
    : name_(name),
      arguments_(std::move(args)),
      location_(std::move(location)) {}

TaintOperation::TaintOperation(const char* name,
                               std::initializer_list<std::u16string> args)
    : name_(name), arguments_(args) {}

TaintOperation::TaintOperation(const char* name,
                               std::vector<std::u16string> args)
    : name_(name), arguments_(std::move(args)) {}

TaintOperation::TaintOperation(const char* name) : name_(name) {}

TaintOperation::TaintOperation(const char* name, TaintLocation location)
    : name_(name), location_(std::move(location)) {}

TaintOperation TaintOperation::ofOneText(
    std::initializer_list<std::u16string> arguments) const {
  TaintOperation one(*this);
  one.number_ = one.numberOfText_ = NumberOfStep();
  one.arguments_.insert(one.arguments_.end(), arguments);
  return one;
}

struct UnchangedText {
  std::string_view name;
  // How many of its first operands make it the same step as another one. A call
  // has the name of the function, its script, the number of the argument and
  // how many there are. A split and a join begin with their separator, a store
  // has the key of the item, and JSON.parse the path of the text.
  uint32_t operands;
  bool moves = false;
};
static constexpr UnchangedText kUnchangedTexts[] = {
    {.name = "Array.join", .operands = 1, .moves = true},
    {.name = "JSON.parse", .operands = 0},
    {.name = "JSON.stringify", .operands = 0},
    {.name = "Object.keys", .operands = 0},
    {.name = "concat", .operands = 0, .moves = true},
    {.name = "for...in", .operands = 0},
    {.name = "function", .operands = 4, .moves = true},
    {.name = "localStorage.getItem", .operands = 1},
    {.name = "sessionStorage.getItem", .operands = 1},
    {.name = "slice", .operands = 0, .moves = true},
    {.name = "split", .operands = 1, .moves = true},
    {.name = "substr", .operands = 0, .moves = true},
    {.name = "substring", .operands = 0, .moves = true}};

int8_t TaintOperation::KindOf(std::string_view name) {
  for (size_t i = 0; i < std::size(kUnchangedTexts); i++) {
    if (kUnchangedTexts[i].name == name) {
      return int8_t(i);
    }
  }
  return -1;
}

bool TaintOperation::movesText() const {
  return canComeBack() && kUnchangedTexts[kind_].moves;
}

bool TaintOperation::isAtSameLocationAs(const TaintOperation& other) const {
  return location_.line() == other.location_.line() &&
         location_.pos() == other.location_.pos() &&
         location_.scriptHash() == other.location_.scriptHash() &&
         location_.filename() == other.location_.filename();
}

bool TaintOperation::isAtSamePlaceAs(const TaintOperation& other) const {
  return isAtSameLocationAs(other) && name_ == other.name_;
}

bool TaintOperation::isSameStepAs(const TaintOperation& other) const {
  if (!isAtSamePlaceAs(other)) {
    return false;
  }
  const size_t most =
      canComeBack() ? kUnchangedTexts[kind_].operands : SIZE_MAX;
  const auto endOf = [most](const std::vector<std::u16string>& operands) {
    return operands.begin() + std::min(most, operands.size());
  };
  return std::equal(arguments_.begin(), endOf(arguments_),
                    other.arguments_.begin(), endOf(other.arguments_));
}

#ifdef DEBUG
void TaintOperation::dump(const TaintOperation& op) {
  // NB - this will not compile under windows due to a bug in VS
  std::wstring_convert<std::codecvt_utf8<char16_t>, char16_t> convert;
  static int n = 0;
  static int totlen = 0;
  static int totsize = 0;
  static int biggest = 0;
  int len = 0;

  std::cout << "************************************************" << std::endl;
  std::cout << "Taint Operation: " << n++ << std::endl;
  std::cout << "************************************************" << std::endl;
  std::cout << "Location: " << convert.to_bytes(op.location().filename()) << ":"
            << op.location().line() << ":" << op.location().pos() << std::endl;
  std::cout << "Function: " << convert.to_bytes(op.location().function())
            << std::endl;
  std::cout << "Args:" << std::endl;
  for (const auto& arg : op.arguments()) {
    len += arg.length();
    std::cout << "  * " << convert.to_bytes(arg) << "(" << arg.length() << ")"
              << std::endl;
  }
  totlen += len;
  biggest = std::max(biggest, len);
  totsize += sizeof(op);
  std::cout << "************************************************" << std::endl;
  std::cout << "Args len: " << len << " total: " << totlen
            << " biggest: " << biggest << std::endl;
  std::cout << "Size: " << sizeof(op) << " total: " << totsize << std::endl;
  std::cout << "************************************************" << std::endl;
}
#else
void TaintOperation::dump(const TaintOperation& op) {}
#endif

namespace {

// The compare-only bit is inherited like the attacker bits, so that it
// survives every string derived from a compare-only source.
uint32_t ComputeSourceMask(uint32_t mask,
                           const TaintOperation& operation) noexcept {
  if (operation.isOfNames()) {
    // The names are not marked in the text, so that it counts as one of a
    // cookie when they are.
    return kNamesMask | (mask & kSecretAttackerSourceMask);
  }
  if (operation.isSource()) {
    mask |= AttackerSourceBit(operation.name()) |
            CompareOnlySourceBit(operation.name());
  }
  return mask;
}

// TaintNode::sender of a step, when that of the step before is |sender|.
uint8_t ComputeSender(uint8_t sender, const TaintOperation& operation) {
  if (!operation.isSource() || strcmp(operation.name(), "MessageEvent") != 0) {
    return sender;
  }
  // One of a port or of a script can have no origin.
  const auto& arguments = operation.arguments();
  const uint32_t origin =
      arguments.empty()
          ? 0
          : mozilla::HashString(arguments[0].data(), arguments[0].length());
  return uint8_t(1 + origin % 255);
}

}  // namespace

// A flow with fewer steps is left as it is.
static constexpr uint16_t kFirstCut = 49;
// What stays of a longer one in any case.
static constexpr size_t kFirstSteps = 8;
static constexpr size_t kNewestSteps = 16;

TaintNode::TaintNode(TaintNode* parent, SharedTaintOperation operation,
                     uint8_t marks, uint8_t round)
    : parent_(parent),
      refcount_(1),
      sourceMask_(
          ComputeSourceMask(parent ? parent->sourceMask_ : 0u, *operation)),
      marks_(marks),
      round_(round || !parent || parent->stepOfRound_ + 1 >= parent->round_
                 ? round
                 : parent->round_),
      steps_(parent ? std::min<int>(parent->steps_ + 1, kMostSteps) : 1),
      nextCut_(parent ? parent->nextCut_.load() : kFirstCut),
      stepOfRound_(round || !round_ ? 0 : parent->stepOfRound_ + 1),
      sender_(ComputeSender(parent ? parent->sender_ : 0, *operation)),
      operation_(std::move(operation)) {
  COUNT_CTOR(TaintNode);
  if (parent_) {
    parent_->addref();
  }
}

uint32_t CollectCompareOnlySourceMask(const StringTaint& taint) {
  if (!taint.hasTaint()) {
    return 0u;
  }
  for (const TaintRange& range : taint) {
    TaintNode* head = range.flow().head();
    if (head && head->compareOnlySourceMask() != 0u) {
      return kCompareOnlySourceMask;
    }
  }
  return 0u;
}

uint32_t CollectSourceMask(const StringTaint& taint) {
  if (!taint.hasTaint()) {
    return 0u;
  }
  uint32_t mask = 0u;
  for (const TaintRange& range : taint) {
    if (const TaintNode* head = range.flow().head()) {
      mask |= head->sourceMask();
    }
  }
  return mask;
}

uint32_t CollectSenders(const StringTaint& taint) {
  uint32_t senders = 0;
  uint8_t before = 0;
  for (const TaintRange& range : taint) {
    const TaintNode* head = range.flow().head();
    const uint8_t sender = head ? head->sender() : 0;
    if (sender != 0 && sender != before) {
      senders = mozilla::AddToHash(senders, sender);
      before = sender;
    }
  }
  return senders;
}

bool IsRangeOfNames(const TaintRange& range) {
  const TaintNode* head = range.flow().head();
  if (!head || !head->hasNames()) {
    return false;
  }
  for (const TaintNode& node : range.flow()) {
    if (node.operation().isSource()) {
      return false;
    }
  }
  return true;
}

bool IsHiddenFromSinks(const TaintRange& range) {
  const TaintNode* head = range.flow().head();
  return head && ((head->compareOnlySourceMask() != 0u &&
                   head->attackerSourceMask() == 0u) ||
                  IsRangeOfNames(range));
}

bool HasRangeHiddenFromSinks(const StringTaint& taint) {
  if (!taint.hasTaint()) {
    return false;
  }
  for (const TaintRange& range : taint) {
    if (IsHiddenFromSinks(range)) {
      return true;
    }
  }
  return false;
}

bool HasSinkTaint(const StringTaint& taint) {
  if (!taint.hasTaint()) {
    return false;
  }
  for (const TaintRange& range : taint) {
    if (!IsHiddenFromSinks(range)) {
      return true;
    }
  }
  return false;
}

uint32_t CollectAttackerSourceMask(const StringTaint& taint,
                                   TaintFlow* outFlow) {
  if (!taint.hasTaint()) {
    return 0u;
  }
  uint32_t mask = 0u;
  bool hasSecretFlow = false;
  for (const TaintRange& range : taint) {
    TaintNode* head = range.flow().head();
    if (!head) {
      continue;
    }
    uint32_t rangeMask = head->attackerSourceMask();
    if (rangeMask == 0u) {
      continue;
    }
    mask |= rangeMask;
    if (outFlow) {
      bool rangeIsSecret = (rangeMask & kSecretAttackerSourceMask) != 0u;
      if (!outFlow->isNotEmpty() || (!hasSecretFlow && rangeIsSecret)) {
        *outFlow = range.flow();
        hasSecretFlow = rangeIsSecret;
      }
    }
  }
  return mask;
}

SafeStringTaint AttackerTaintOf(const StringTaint& taint) {
  SafeStringTaint attacker;
  for (const TaintRange& range : taint) {
    const TaintNode* head = range.flow().head();
    if (head && head->attackerSourceMask() != 0u &&
        range.end() - range.begin() <= kMaxValueLengthInCode) {
      attacker.append(range);
    }
  }
  return attacker;
}

void TaintNode::addref() {
  // Relaxed is sufficient: taking a new reference implies the caller already
  // holds one, so no other thread can destroy the node concurrently.
  uint32_t prev = refcount_.fetch_add(1, std::memory_order_relaxed);
  if (prev == 0xffffffff) {
    MOZ_CRASH("TaintNode refcount overflow");
  }
}

// Releases the parent of a freed node in the loop rather than in the
// destructor, so that freeing a long flow cannot overflow the stack.
void TaintNode::release() {
  TaintNode* node = this;
  while (node) {
    MOZ_ASSERT(node->refcount_ > 0);

    // The decrement and the zero test must be a single atomic operation,
    // otherwise two threads dropping the last two references can both observe
    // zero and double free. Release/acquire pairing ensures all prior writes
    // are visible to the thread that runs the destructor.
    if (node->refcount_.fetch_sub(1, std::memory_order_release) != 1) {
      return;
    }
    std::atomic_thread_fence(std::memory_order_acquire);
    TaintNode* parent = std::exchange(node->parent_, nullptr);
    delete node;
    node = parent;
  }
}

TaintNode::~TaintNode() { COUNT_DTOR(TaintNode); }

// Null in place of a step of kNamesOperation, which ends an iteration.
static TaintNode* UnlessOfNames(TaintNode* node) {
  return node && node->operation().isOfNames() ? nullptr : node;
}

TaintFlow::Iterator::Iterator(TaintNode* head)
    : current_(UnlessOfNames(head)) {}

TaintFlow::Iterator::Iterator() : current_(nullptr) {}

TaintFlow::Iterator::Iterator(const Iterator& other)
    : current_(other.current_) {}

TaintFlow::Iterator& TaintFlow::Iterator::operator++() {
  current_ = UnlessOfNames(current_->parent());
  return *this;
}

TaintNode& TaintFlow::Iterator::operator*() const { return *current_; }

bool TaintFlow::Iterator::operator==(const Iterator& other) const {
  return current_ == other.current_;
}

bool TaintFlow::Iterator::operator!=(const Iterator& other) const {
  return current_ != other.current_;
}

TaintFlow::TaintFlow() : head_(nullptr) { COUNT_CTOR(TaintFlow); }

TaintFlow::TaintFlow(TaintNode* head) : head_(head) {
  COUNT_CTOR(TaintFlow);
}

TaintFlow::TaintFlow(const TaintOperation& source)
    : head_(new TaintNode(nullptr,
                          std::make_shared<const TaintOperation>(source))) {
  COUNT_CTOR(TaintFlow);
}

TaintFlow::TaintFlow(const TaintFlow& other) : head_(other.head_) {
  COUNT_CTOR(TaintFlow);
  if (head_) {
    head_->addref();
  }
}

TaintFlow::TaintFlow(const TaintFlow* other) : head_(nullptr) {
  COUNT_CTOR(TaintFlow);
  if (other) {
    head_ = other->head_;
    if (head_) {
      head_->addref();
    }
  }
}

TaintFlow::TaintFlow(TaintFlow&& other) noexcept : head_(other.head_) {
  COUNT_CTOR(TaintFlow);
  other.head_ = nullptr;
}

TaintFlow::~TaintFlow() {
  COUNT_DTOR(TaintFlow);
  if (head_) {
    head_->release();
  }
}

TaintFlow& TaintFlow::operator=(const TaintFlow& other) {
  if (this == &other) {
    return *this;
  }
  if (head_) {
    head_->release();
  }

  head_ = other.head_;
  if (head_) {
    head_->addref();
  }

  return *this;
}

TaintFlow& TaintFlow::operator=(TaintFlow&& other) noexcept {
  std::swap(head_, other.head_);
  return *this;
}

const TaintFlow& TaintFlow::getEmptyTaintFlow() {
  // Immortal singleton: avoids COUNT_CTOR/DTOR and static destruction so
  // teardown after NS_ShutdownXPCOM cannot lock nsTraceRefcnt's destroyed mutex
  // or skew XPCOM_MEM_BLOAT_LOG leak counts.
  union ImmortalEmptyFlow {
    TaintFlow flow;
    constexpr ImmortalEmptyFlow() noexcept : flow(UntrackedEmptyTag{}) {}
    ~ImmortalEmptyFlow() {}
  };
  static const ImmortalEmptyFlow empty;
  return empty.flow;
}

const TaintOperation& TaintFlow::source() const {
  TaintNode* source = head_;
  while (source->parent() != nullptr) {
    source = source->parent();
  }

  return source->operation();
}

// How many rounds of a loop a flow keeps, and how many steps a round can have.
static constexpr uint32_t kRounds = 4;
static constexpr uint32_t kSteps = 24;

TaintFlow& TaintFlow::extend(SharedTaintOperation operation) {
  uint32_t rounds = 1;
  if (operation->movesText()) {
    // The last of kRounds same steps stands for all further ones. Only the
    // steps since the newest one that is no move count, so that the order stays
    // true: code that runs again after a decoder leaves its steps again. A loop
    // with more than kSteps steps in a round is not found.
    uint32_t left = (kRounds - 1) * kSteps;
    for (TaintNode* node = head_; node && left > 0 && rounds < kRounds &&
                                  node->operation().movesText();
         node = node->parent()) {
      left--;
      if (node->operation().isSameStepAs(*operation)) {
        if (node->repeats()) {
          return *this;
        }
        rounds++;
      }
    }
  } else {
    if (goBackToLastRound(*operation)) {
      return *this;
    }
    if (head_ && head_->steps_ >= head_->nextCut_) {
      const std::vector<TaintNode*> nodes = nodesOfFlow();
      if (goBackOverRounds(nodes, operation)) {
        return *this;
      }
      leaveOutWhatComesAgain(nodes);
    }
  }
  return addNode(std::move(operation),
                 rounds == kRounds ? TaintNode::kRepeats : 0);
}

// The number of steps at which a flow of |steps| steps is looked at again: not in
// each round of a loop, and seldom when its steps all differ.
static uint16_t NextCut(size_t steps) {
  return uint16_t(std::min<size_t>(
      steps + std::max<size_t>(steps / 2,
                               kFirstCut - kFirstSteps - kNewestSteps),
      UINT16_MAX));
}

// Whether a flow is a loop, of which about half of the steps go. Any other one is
// not worth a copy.
static bool IsWorthACut(size_t gone, size_t steps) {
  return gone * 5 >= steps * 2;
}

std::vector<TaintNode*> TaintFlow::nodesOfFlow() const {
  std::vector<TaintNode*> nodes;
  nodes.reserve(steps());
  // An iterator would end at a step of kNamesOperation, and the flow of the
  // names is behind it.
  for (TaintNode* node = head_; node; node = node->parent()) {
    nodes.push_back(node);
  }
  return nodes;
}

bool TaintFlow::goBackToLastRound(const TaintOperation& operation) {
  if (!head_ || !head_->round_ ||
      head_->stepOfRound_ + 1 != head_->round_) {
    return false;
  }
  TaintNode* last = head_;
  while (last->stepOfRound_) {
    last = last->parent();
  }
  if (last->sourceMask() != head_->sourceMask() ||
      !last->operation().isSameStepAs(operation)) {
    return false;
  }
  TaintNode* before = last->parent();
  for (TaintNode* node = head_; node != last; node = node->parent()) {
    if (!node->operation().isSameStepAs(before->operation())) {
      return false;
    }
    before = before->parent();
  }
  last->addref();
  *this = TaintFlow(last);
  return true;
}

bool TaintFlow::goBackOverRounds(const std::vector<TaintNode*>& nodes,
                                 const SharedTaintOperation& operation) {
  // On a step of kNamesOperation nobody would see the gap. The next one looks.
  if (operation->isOfNames()) {
    return false;
  }
  const size_t first = nodes.size() - std::min(nodes.size(), kFirstSteps);
  for (size_t round = 1; round <= std::min<size_t>(first, kSteps); round++) {
    if (!nodes[round - 1]->operation().isSameStepAs(*operation)) {
      continue;
    }
    // How many of the newest steps are the same as those of a round before.
    size_t same = 0;
    while (same + round < first &&
           nodes[same]->sourceMask() == nodes[same + round]->sourceMask() &&
           nodes[same]->operation().isSameStepAs(
               nodes[same + round]->operation())) {
      same++;
    }
    // With |operation| the newest steps are as many as stay in any case.
    if (same < std::max(kNewestSteps - 1, round)) {
      continue;
    }
    // Each step that goes and each of the newest has its like among those that
    // stay.
    const size_t back =
        std::min((same + 1 - kNewestSteps) / round + 1, same / round) * round;
    if (!IsWorthACut(back, nodes.size())) {
      // Loops before this one have left steps, which only the other way finds.
      return false;
    }
    TaintNode* last = nodes[back];
    last->addref();
    *this = TaintFlow(last);
    addNode(operation, TaintNode::kAfterGap, round);
    head_->nextCut_ = NextCut(head_->steps_);
    return true;
  }
  return false;
}

void TaintFlow::leaveOutWhatComesAgain(const std::vector<TaintNode*>& nodes) {
  // A loop with more steps in a round is not found.
  constexpr size_t kLongestRound = 1024;
  std::vector<uint64_t> places;
  places.reserve(nodes.size());
  for (const TaintNode* node : nodes) {
    const TaintLocation& location = node->operation().location();
    places.push_back(uint64_t(location.line()) << 32 | location.pos());
  }
  const auto comesAgain = [&](size_t i) {
    const TaintOperation& operation = nodes[i]->operation();
    const size_t last = i > kLongestRound ? i - kLongestRound : 0;
    for (size_t newer = i; newer-- > last;) {
      // A helper reads all keys of a store at one place, and an escaper splits
      // by all of its characters there.
      if (places[newer] == places[i] &&
          (operation.canComeBack()
               ? nodes[newer]->operation().isSameStepAs(operation)
               : nodes[newer]->operation().isAtSamePlaceAs(operation))) {
        return true;
      }
    }
    return false;
  };
  const size_t first = nodes.size() - std::min(nodes.size(), kFirstSteps);
  std::vector<bool> goes(nodes.size());
  size_t gone = 0;
  for (size_t i = kNewestSteps; i < first; i++) {
    // A read that brings a further input stays, and so does what hides the names
    // of an object, also when the text of that object is a name itself.
    goes[i] = nodes[i]->sourceMask() == nodes[i + 1]->sourceMask() &&
              !nodes[i]->operation().isOfNames() && comesAgain(i);
    gone += goes[i];
  }
  if (!IsWorthACut(gone, nodes.size())) {
    // The texts that share the flow do not ask again.
    head_->nextCut_ = NextCut(nodes.size());
    return;
  }
  leaveOut(nodes, goes);
}

void TaintFlow::keepOnlySources() {
  const std::vector<TaintNode*> nodes = nodesOfFlow();
  // The names would leave a step of kNamesOperation out, with its gap.
  const size_t newest = head_ && head_->operation().isOfNames() ? 1 : 0;
  std::vector<bool> goes(nodes.size());
  NewSources sources;
  for (size_t i = nodes.size(); i-- > 0;) {
    goes[i] = !sources.hasToStay(*nodes[i]) && i != newest;
  }
  if (std::find(goes.begin(), goes.end(), true) != goes.end()) {
    leaveOut(nodes, goes);
  }
}

bool NewSources::hasToStay(TaintNode& node) {
  const TaintOperation& operation = node.operation();
  if (operation.isOfNames()) {
    // The steps since then are a flow of their own.
    names_.clear();
    return true;
  }
  if (operation.isSource() && std::find(names_.begin(), names_.end(),
                                        operation.name()) == names_.end()) {
    names_.push_back(operation.name());
    return true;
  }
  return !node.parent();
}

// The marks of the nodes of a flow, the newest first, when those that go are left
// out. The newest step that stays of the flow of another text ends it then, and
// the oldest one begins it. When none stays, neither mark does.
static std::vector<uint8_t> MarksOfTheRest(const std::vector<TaintNode*>& nodes,
                                           const std::vector<bool>& goes) {
  constexpr size_t kNone = SIZE_MAX;
  constexpr uint8_t kOfNoOther = TaintNode::kRepeats | TaintNode::kAfterGap;
  struct Other {
    size_t newest = kNone;
    size_t oldest = kNone;
  };
  std::vector<uint8_t> marks(nodes.size());
  std::vector<Other> open;
  size_t last = kNone;
  for (size_t i = 0; i < nodes.size(); i++) {
    marks[i] |= nodes[i]->marks() & kOfNoOther;
    open.resize(open.size() + nodes[i]->endsOthers());
    if (!goes[i]) {
      last = i;
      for (Other& other : open) {
        other.newest = std::min(other.newest, i);
        other.oldest = i;
      }
    }
    for (uint32_t begins = nodes[i]->beginsOthers(); begins > 0; begins--) {
      // One that append() still puts on top has no end yet.
      Other other{kNone, last};
      if (!open.empty()) {
        other = open.back();
        open.pop_back();
      }
      if (other.newest != kNone) {
        marks[other.newest] =
            TaintNode::WithOther(marks[other.newest], TaintNode::kEndsOther);
      }
      if (other.oldest != kNone) {
        marks[other.oldest] =
            TaintNode::WithOther(marks[other.oldest], TaintNode::kBeginsOther);
      }
    }
  }
  return marks;
}

void TaintFlow::leaveOut(const std::vector<TaintNode*>& nodes,
                         const std::vector<bool>& goes) {
  const std::vector<uint8_t> marks = MarksOfTheRest(nodes, goes);
  // All up to the first one that goes or gets another mark are shared with the
  // flow as it was.
  size_t i = nodes.size();
  while (i > 0 && !goes[i - 1] && marks[i - 1] == nodes[i - 1]->marks()) {
    i--;
  }
  TaintFlow flow;
  if (i < nodes.size()) {
    nodes[i]->addref();
    flow = TaintFlow(nodes[i]);
  }
  uint8_t gap = 0;
  while (i-- > 0) {
    if (goes[i]) {
      gap = TaintNode::kAfterGap;
    } else if (nodes[i]->operation().isOfNames()) {
      // The names leave this step out, so the next one tells of the gap.
      flow.addNode(nodes[i]->sharedOperation(), marks[i]);
    } else {
      flow.addNode(nodes[i]->sharedOperation(), marks[i] | gap);
      gap = 0;
    }
  }
  flow.head_->nextCut_ = NextCut(flow.head_->steps_);
  *this = flow;
}

const TaintFlow& SharedSteps::extend(const TaintFlow& flow,
                                     const SharedTaintOperation& operation,
                                     uint8_t marks) {
  TaintNode* head = flow.head();
  for (Step& step : known_) {
    TaintNode* before = step.before.head();
    // Two nodes of one step on one flow are the same as well.
    if (step.operation == operation &&
        (before == head ||
         (before && head && before->parent() == head->parent() &&
          before->sharedOperation() == head->sharedOperation() &&
          before->marks() == head->marks()))) {
      step.wasUsed = true;
      return step.after;
    }
  }
  while (known_[next_].wasUsed) {
    known_[next_].wasUsed = false;
    next_ = (next_ + 1) % std::size(known_);
  }
  Step& step = known_[next_];
  next_ = (next_ + 1) % std::size(known_);
  step.before = flow;
  step.operation = operation;
  step.after = flow;
  return marks != 0 ? step.after.addNode(operation, marks)
                    : step.after.extend(operation);
}

TaintFlow& TaintFlow::addNode(SharedTaintOperation operation, uint8_t marks,
                              uint8_t round) {
  TaintNode* newhead = new TaintNode(head_, std::move(operation), marks, round);
  if (head_) {
    head_->release();
  }
  head_ = newhead;
  return *this;
}

void TaintFlow::addStepOf(const TaintNode& node, uint8_t marks) {
  if (marks != 0) {
    addNode(node.sharedOperation(), marks);
  } else {
    extend(node.sharedOperation());
  }
}

TaintFlow& TaintFlow::extend(TaintOperation operation) {
  return extend(std::make_shared<const TaintOperation>(std::move(operation)));
}

TaintFlow::Iterator TaintFlow::begin() const { return Iterator(head_); }

TaintFlow::Iterator TaintFlow::end() const { return Iterator(); }

uint32_t TaintFlow::numberOfLastStep() const {
  for (const TaintNode& node : *this) {
    if (!node.operation().isOfParsedNames()) {
      return node.operation().numberOfText();
    }
  }
  return 0;
}

TaintFlow TaintFlow::extend(const TaintFlow& flow, TaintOperation operation) {
  TaintFlow extended(flow);
  extended.extend(std::move(operation));
  return extended;
}

uint32_t TaintFlow::sourcesOfNames() const {
  uint32_t mask = 0u;
  TaintNode* node = head_;
  for (; node && !node->operation().isOfNames(); node = node->parent()) {
    if (node->operation().isSource()) {
      mask |= AttackerSourceBit(node->operation().name());
    }
  }
  return node && node->parent() ? mask | node->parent()->attackerSourceMask()
                                : 0u;
}

TaintFlow TaintFlow::flowOfNames() const {
  std::vector<const TaintNode*> steps;
  TaintNode* node = head_;
  for (; node && !node->operation().isOfNames(); node = node->parent()) {
    steps.push_back(node);
  }
  if (!node || !node->parent()) {
    return TaintFlow();
  }
  node->parent()->addref();
  TaintFlow flow(node->parent());
  for (auto it = steps.rbegin(); it != steps.rend(); ++it) {
    flow.addStepOf(**it, (*it)->marks());
  }
  return flow;
}

TaintFlow TaintFlow::append(const TaintFlow& first, const TaintFlow& second,
                            bool isOfOther) {
  TaintFlow outFlow(first);

  // A vector rather than a std::stack: the latter is deque backed and
  // allocates a full chunk even for very short flows.
  std::vector<const TaintNode*> nodes;
  for (TaintNode* node = second.head(); node; node = node->parent()) {
    nodes.push_back(node);
  }
  for (auto it = nodes.rbegin(); it != nodes.rend(); ++it) {
    uint8_t marks = (*it)->marks();
    if (isOfOther && it == nodes.rbegin()) {
      marks = TaintNode::WithOther(marks, TaintNode::kBeginsOther);
    }
    if (isOfOther && *it == nodes.front()) {
      marks = TaintNode::WithOther(marks, TaintNode::kEndsOther);
    }
    outFlow.addStepOf(**it, marks);
  }
  return outFlow;
}

TaintRange::TaintRange() : begin_(0), end_(0), flow_() {
  COUNT_CTOR(TaintRange);
}

TaintRange::TaintRange(uint32_t begin, uint32_t end, TaintFlow flow)
    : begin_(begin), end_(end), flow_(std::move(flow)) {
  COUNT_CTOR(TaintRange);
  MOZ_ASSERT(begin <= end);
}

TaintRange::TaintRange(const TaintRange& other)
    : begin_(other.begin_), end_(other.end_), flow_(other.flow_) {
  COUNT_CTOR(TaintRange);
}

TaintRange::TaintRange(TaintRange&& other) noexcept
    : begin_(other.begin_), end_(other.end_), flow_(std::move(other.flow_)) {
  COUNT_CTOR(TaintRange);
}

TaintRange::~TaintRange() { COUNT_DTOR(TaintRange); }

TaintRange& TaintRange::operator=(const TaintRange& other) {
  begin_ = other.begin_;
  end_ = other.end_;
  flow_ = other.flow_;

  return *this;
}

TaintRange& TaintRange::operator=(TaintRange&& other) noexcept {
  begin_ = other.begin_;
  end_ = other.end_;
  flow_ = std::move(other.flow_);

  return *this;
}

bool TaintRange::operator<(const TaintRange& other) const {
  return this->end() < other.begin();
}

// A half open range [begin, end) sorts before an index when it ends at or
// before it. Using < here made lower_bound stop on the range ending exactly
// at the index, so at() reported no taint on every boundary between two
// adjacent ranges.
bool TaintRange::operator<(uint32_t index) const {
  return this->end() <= index;
}

bool TaintRange::operator>(uint32_t index) const {
  return this->begin() > index;
}

bool TaintRange::operator==(uint32_t index) const {
  return this->contains(index);
}

bool TaintRange::contains(uint32_t index) const {
  return this->begin() <= index && this->end() > index;
}

void TaintRange::resize(uint32_t begin, uint32_t end) {
  MOZ_ASSERT(begin <= end);

  begin_ = begin;
  end_ = end;
}

/**
 * Some helper functions for converting between ASCII (octets) and base64
 *(sextets)
 *
 * Octet  |0              |1               |2             |
 * --------------------------------------------------------
 * Bit    |           |   |       |        |  |           |
 * --------------------------------------------------------
 * Sextet |0          |1          |2          |3          |
 *
 * In both convertBaseBegin and convertBaseEnd:
 *
 * ntet:   is the index of the input character
 * nwidth: is the bit width of the input (for ASCII = 8)
 * mwidth: is the bit width of the output (for Base64 = 6)
 *
 * In the case of convertBaseBegin, the bit index of the first bit is computed
 * and converted.
 *
 * For convertBaseEnd, ntet is the character behind the range, and the result is
 * rounded up.
 *
 * Note that this means there will be some slight over-tainting on converting to
 * and from base64
 *
 **/
uint32_t TaintRange::convertBaseBegin(uint32_t ntet, uint32_t nwidth,
                                      uint32_t mwidth) {
  MOZ_ASSERT(ntet >= 0);
  MOZ_ASSERT(nwidth > 0);
  MOZ_ASSERT(mwidth > 0);

  return uint64_t(ntet) * nwidth / mwidth;
}

uint32_t TaintRange::convertBaseEnd(uint32_t ntet, uint32_t nwidth,
                                    uint32_t mwidth) {
  MOZ_ASSERT(ntet >= 0);
  MOZ_ASSERT(nwidth > 0);
  MOZ_ASSERT(mwidth > 0);

  // A character that holds any bit of the last byte is part of the range. The
  // way back leaves out a byte of which it has the first two bits alone: in a
  // text of btoa() these come from the byte behind the range.
  return (uint64_t(ntet) * nwidth + std::min(nwidth, mwidth) - 1) / mwidth;
}

void TaintRange::toBase64() {
  resize(convertBaseBegin(begin_, 8, 6), convertBaseEnd(end_, 8, 6));
}

void TaintRange::fromBase64() {
  resize(convertBaseBegin(begin_, 6, 8), convertBaseEnd(end_, 6, 8));
}

#ifdef DEBUG

static void check_ranges(const std::vector<TaintRange>* ranges) {
  uint32_t last_end = 0;

  if (!ranges) {
    return;
  }

  for (auto& range : *ranges) {
    MOZ_ASSERT(range.begin() < range.end());
    MOZ_ASSERT(last_end <= range.begin());
    last_end = range.end();
  }
}

#  define CHECK_RANGES(ranges) check_ranges((ranges))
#else
#  define CHECK_RANGES(ranges)
#endif

StringTaint::StringTaint(const TaintRange& range) {
  COUNT_CTOR(StringTaint);
  ranges_ = new std::vector<TaintRange>;
  ranges_->push_back(range);
  CHECK_RANGES(ranges_);
}

StringTaint::StringTaint(uint32_t begin, uint32_t end,
                         const TaintOperation& operation) {
  COUNT_CTOR(StringTaint);
  ranges_ = new std::vector<TaintRange>;
  TaintRange range(begin, end, TaintFlow(operation));
  ranges_->push_back(range);
  CHECK_RANGES(ranges_);
}

StringTaint::StringTaint(const TaintFlow& flow, uint32_t length)
    : ranges_(nullptr) {
  // Only create the taint if there are entries in the flow
  if (flow) {
    COUNT_CTOR(StringTaint);
    ranges_ = new std::vector<TaintRange>;
    ranges_->emplace_back(0, length, flow);
    CHECK_RANGES(ranges_);
  }
}

std::vector<TaintRange>* StringTaint::copyOf(
    const std::vector<TaintRange>& ranges) {
  auto* copy = new std::vector<TaintRange>(ranges);
#ifdef DEBUG
  // As COUNT_CTOR, which needs an object, and there is none yet.
  JS::LogCtor(copy, "StringTaint", sizeof(StringTaint));
#endif
  CHECK_RANGES(copy);
  return copy;
}

void StringTaint::assignFromSubTaint(const StringTaint& other, uint32_t begin,
                                     uint32_t end) {
  // Nothing can be selected, so don't allocate a vector just to throw it away.
  if (end <= begin) {
    clear();
    return;
  }

  const auto& source = *other.ranges_;

  // Use binary search to get first range
  auto first = std::lower_bound(source.begin(), source.end(), begin);

  // Allocated lazily so that a selection matching no range costs nothing.
  std::vector<TaintRange>* ranges = nullptr;
  for (auto range = first; range != source.end(); range++) {
    if (range->begin() < end && range->end() > begin) {
      if (!ranges) {
        COUNT_CTOR(StringTaint);
        ranges = new std::vector<TaintRange>();
      }
      ranges->emplace_back(std::max(range->begin(), begin) - begin,
                           std::min(range->end(), end) - begin, range->flow());
    }
    // Break out early if possible
    if (range->end() > end) {
      break;
    }
  }

  clear();
  ranges_ = ranges;
  CHECK_RANGES(ranges_);
}

void StringTaint::deleteRanges() {
  delete ranges_;
  ranges_ = nullptr;
  COUNT_DTOR(StringTaint);
}

void StringTaint::clearRangesBetween(uint32_t begin, uint32_t end) {
  MOZ_ASSERT(begin <= end);

  // Ranges are kept sorted and disjoint, so the affected ones form a
  // contiguous run that can be trimmed in place without reallocating.
  if (begin == end) {
    return;
  }

  auto& ranges = *ranges_;

  size_t i = 0;
  while (i < ranges.size() && ranges[i].end() <= begin) {
    i++;
  }
  if (i == ranges.size() || ranges[i].begin() >= end) {
    return;
  }

  // A range that strictly contains the cleared span splits in two. No other
  // range can overlap the span in that case.
  if (ranges[i].begin() < begin && ranges[i].end() > end) {
    TaintRange tail(end, ranges[i].end(), ranges[i].flow());
    ranges[i].resize(ranges[i].begin(), begin);
    ranges.insert(ranges.begin() + i + 1, std::move(tail));
    CHECK_RANGES(ranges_);
    return;
  }

  // Trim the range overlapping the start of the span, then the one
  // overlapping its end, and drop everything in between.
  size_t first = i;
  if (ranges[i].begin() < begin) {
    ranges[i].resize(ranges[i].begin(), begin);
    first = ++i;
  }
  while (i < ranges.size() && ranges[i].end() <= end) {
    i++;
  }
  if (i < ranges.size() && ranges[i].begin() < end) {
    ranges[i].resize(end, ranges[i].end());
  }
  ranges.erase(ranges.begin() + first, ranges.begin() + i);

  if (ranges.empty()) {
    clear();
  }
  CHECK_RANGES(ranges_);
}

void StringTaint::shiftRanges(uint32_t index, int amount) {
  MOZ_ASSERT(index + amount >= 0);  // amount can be negative

  if (0 == amount) {
    return;
  }

  auto& ranges = *ranges_;

  size_t i = 0;
  while (i < ranges.size() && ranges[i].end() <= index) {
    i++;
  }
  if (i == ranges.size()) {
    return;
  }

  // At most one range straddles the insertion point and has to be split.
  if (ranges[i].begin() < index) {
    MOZ_ASSERT(amount >= 0);
    TaintRange tail(index + amount, ranges[i].end() + amount, ranges[i].flow());
    ranges[i].resize(ranges[i].begin(), index);
    ranges.insert(ranges.begin() + i + 1, std::move(tail));
    i += 2;
  }
  for (; i < ranges.size(); i++) {
    ranges[i].resize(ranges[i].begin() + amount, ranges[i].end() + amount);
  }
  CHECK_RANGES(ranges_);
}

void StringTaint::insertRanges(uint32_t index, const StringTaint& taint) {
  // Inserting a taint into itself would read from the vector while it is
  // being resized, so work from a copy.
  if (&taint == this) {
    SafeStringTaint copy(taint);
    insert(index, copy);
    return;
  }

  const auto& inserted = *taint.ranges_;

  if (!ranges_) {
    COUNT_CTOR(StringTaint);
    ranges_ = new std::vector<TaintRange>();
  }

  auto& ranges = *ranges_;

  size_t pos = 0;
  while (pos < ranges.size() && ranges[pos].begin() < index) {
    MOZ_ASSERT(ranges[pos].end() <= index);
    pos++;
  }

  ranges.insert(ranges.begin() + pos, inserted.size(), TaintRange());
  for (const auto& range : inserted) {
    ranges[pos++] =
        TaintRange(range.begin() + index, range.end() + index, range.flow());
  }

  CHECK_RANGES(ranges_);
}

const StringTaint& EmptyTaintRef() {
  static const StringTaint sEmptyTaint;
  return sEmptyTaint;
}

const TaintFlow* StringTaint::flowAt(uint32_t index) const {
  auto rangeItr = std::lower_bound(ranges_->begin(), ranges_->end(), index);
  if (rangeItr != ranges_->end()) {
    if (rangeItr->contains(index)) {
      return &rangeItr->flow();
    }
  }
  return nullptr;
}

const TaintFlow& StringTaint::atRef(uint32_t index) const {
  if (const TaintFlow* flow = at(index)) {
    return *flow;
  }
  return TaintFlow::getEmptyTaintFlow();
}

void StringTaint::set(uint32_t index, const TaintFlow& flow) {
  // Common case: append a single character to a string.
  if (!ranges_ || index >= ranges_->back().end()) {
    append(TaintRange(index, index + 1, flow));
  } else {
    clearAt(index);
    // insert() offsets the given ranges by |index|, so the range has to start
    // at zero. SafeStringTaint so the temporary releases its range vector;
    // a plain StringTaint has a trivial destructor and would leak it.
    SafeStringTaint single(TaintRange(0, 1, flow));
    insert(index, single);
  }
  CHECK_RANGES(ranges_);
}

StringTaint& StringTaint::subtaint(uint32_t begin, uint32_t end) {
  MOZ_ASSERT(begin <= end);
  StringTaint subtaint(*this, begin, end);
  // Assign will steal the pointer from st
  assign(subtaint.ranges_);
  return *this;
}

StringTaint& StringTaint::subtaint(uint32_t index) {
  return subtaint(index, index + 1);
}

uint32_t StringTaint::numberOfLastStep() const {
  if (!ranges_) {
    return 0;
  }
  uint32_t last = 0;
  const TaintOperation* before = nullptr;
  for (const TaintRange& range : *ranges_) {
    // The ranges of one text mostly share their last step.
    const TaintNode* head = range.flow().head();
    if (head && &head->operation() != before) {
      last = std::max(last, range.flow().numberOfLastStep());
      before = &head->operation();
    }
  }
  return last;
}

StringTaint& StringTaint::extend(TaintOperation operation) {
  if (!ranges_) {
    return *this;
  }
  auto shared = std::make_shared<const TaintOperation>(std::move(operation));
  return extendPerRange([&](const TaintRange&) { return shared; });
}

StringTaint& StringTaint::overlay(uint32_t begin, uint32_t end,
                                  const TaintOperation& operation) {
  return overlay(begin, end, TaintFlow(operation), false);
}

StringTaint& StringTaint::overlay(uint32_t begin, uint32_t end,
                                  const TaintFlow& flow) {
  return overlay(begin, end, flow, true);
}

StringTaint& StringTaint::overlay(uint32_t begin, uint32_t end,
                                  const TaintFlow& flow, bool isOfOther) {
  MOZ_ASSERT(begin <= end);
  CHECK_RANGES(ranges_);

  if (begin == end) {
    return *this;
  }

  // Check if the flow is empty
  if (!flow) {
    return *this;
  }

  // If there are no ranges, get out quick
  if (!ranges_) {
    COUNT_CTOR(StringTaint);
    ranges_ = new std::vector<TaintRange>();
    ranges_->emplace_back(begin, end, flow);
    return *this;
  }

  COUNT_CTOR(StringTaint);
  auto* ranges = new std::vector<TaintRange>();
  ranges->reserve(ranges_->size() * 2 + 2);

  // A source has one step, which ranges that share a flow share too.
  SharedSteps steps;
  TaintNode* added = flow.head();
  const bool isOneStep = !added->parent() && !added->repeats();
  const uint8_t marks =
      isOfOther ? TaintNode::kEndsOther | TaintNode::kBeginsOther : 0;

  auto current = this->begin();
  auto next = this->begin();

  // Move to second range
  next++;

  // Add overlap of overlay with space before first range
  if (begin < current->begin()) {
    ranges->emplace_back(begin, std::min(current->begin(), end), flow);
  }

  while (current != this->end()) {
    // Internal methods should ensure that ranges are self-consistent
    MOZ_ASSERT(current->begin() <= current->end());

    // If this range has *no* overlap with the overlay, just add the range
    if ((end <= current->begin()) || (begin >= current->end())) {
      ranges->emplace_back(current->begin(), current->end(), current->flow());
    } else {
      // Non-overlap at the start of the range
      if (begin > current->begin()) {
        ranges->emplace_back(current->begin(), begin, current->flow());
      }
      // Overlap inside the range
      if ((current->begin() < end) && (current->end() > begin)) {
        ranges->emplace_back(
            std::max(current->begin(), begin), std::min(current->end(), end),
            isOneStep
                ? steps.extend(current->flow(), added->sharedOperation(), marks)
                : TaintFlow::append(current->flow(), flow, isOfOther));
      }
      // Non-overlap at the end of the range
      if (end < current->end()) {
        ranges->emplace_back(end, current->end(), current->flow());
      }
    }

    // If we are not on the last range, check the gap to the next range
    if (next != this->end()) {
      MOZ_ASSERT(next->begin() <= next->end());
      MOZ_ASSERT(next->begin() >= current->end());

      // Overlap of the overlay with the gap to the next range
      if ((current->end() < end) && (next->begin() > begin) &&
          (next->begin() > current->end())) {
        ranges->emplace_back(std::max(current->end(), begin),
                             std::min(next->begin(), end), flow);
      }
      next++;
    }
    current++;
  }

  // Add overlap of overlay with space after last range
  if (end > ranges_->back().end()) {
    ranges->emplace_back(std::max(ranges_->back().end(), begin), end, flow);
  }

  // Finally assign the ranges
  assign(ranges);
  return *this;
}

StringTaint& StringTaint::append(TaintRange range) {
  MOZ_ASSERT_IF(ranges_, ranges_->back().end() <= range.begin());

  // If the appending taint range has an empty flow, don't add it
  if (!range.flow()) {
    return *this;
  }

  if (!ranges_) {
    COUNT_CTOR(StringTaint);
    ranges_ = new std::vector<TaintRange>;
  }
  // See if we can merge the two taint ranges.
  if (ranges_->size() > 0) {
    TaintRange& last = ranges_->back();
    if (last.end() == range.begin() && last.flow() == range.flow()) {
      last.resize(last.begin(), range.end());
      return *this;
    }
  }

  ranges_->push_back(std::move(range));
  CHECK_RANGES(ranges_);
  return *this;
}

void StringTaint::concatRanges(const StringTaint& other, uint32_t offset) {
  MOZ_ASSERT_IF(ranges_ && ranges_->size() > 0,
                ranges_->back().end() <= offset);

  // No reserve() here: append() merges adjacent ranges sharing a flow, so
  // growing to an exact size on each call would defeat geometric growth.
  for (const auto& range : *other.ranges_) {
    append(
        TaintRange(range.begin() + offset, range.end() + offset, range.flow()));
  }
}

bool StringTaint::rangesFit(uint32_t length) const {
  uint32_t last = 0;
  for (const auto& range : *ranges_) {
    if (range.begin() < last || range.end() <= range.begin()) {
      return false;
    }
    last = range.end();
  }
  return last <= length;
}

void StringTaint::cutTo(uint32_t length) {
  StringTaint fitting;
  uint32_t last = 0;
  for (const auto& range : *ranges_) {
    const uint32_t begin = std::max(range.begin(), last);
    const uint32_t end = std::min(range.end(), length);
    if (begin < end) {
      fitting.append(TaintRange(begin, end, range.flow()));
      last = end;
    }
  }
  assign(fitting.ranges_);
}

void StringTaint::concat(const TaintFlow& flow, uint32_t offset) {
  TaintRange range(offset, offset + 1, flow);
  append(range);
}

// Slight hack, see below.
MOZ_RUNINIT static std::vector<TaintRange> empty_taint_range_vector;

std::vector<TaintRange>::iterator StringTaint::begin() {
  // We still need to return an iterator even if there are no ranges stored in
  // this instance. In that case we don't have a std::vector though. Solution:
  // use a static std::vector.
  if (!ranges_) {
    return empty_taint_range_vector.begin();
  }
  return ranges_->begin();
}

std::vector<TaintRange>::iterator StringTaint::end() {
  if (!ranges_) {
    return empty_taint_range_vector.end();
  }
  return ranges_->end();
}

std::vector<TaintRange>::const_iterator StringTaint::begin() const {
  if (!ranges_) {
    return empty_taint_range_vector.begin();
  }
  return ranges_->begin();
}

std::vector<TaintRange>::const_iterator StringTaint::end() const {
  if (!ranges_) {
    return empty_taint_range_vector.end();
  }
  return ranges_->end();
}

void StringTaint::assign(std::vector<TaintRange>* ranges) {
  clear();
  if (ranges && ranges->size() > 0) {
    ranges_ = ranges;
  } else {
    ranges_ = nullptr;
    // Only count a destruction if a vector was actually allocated, otherwise
    // the ctor/dtor counts get out of balance for a null argument.
    if (ranges) {
      COUNT_DTOR(StringTaint);
      delete ranges;
    }
  }
  CHECK_RANGES(ranges_);
}

void StringTaint::removeOverlaps() {
  // Nothing to do if empty or only one range
  if (!ranges_ || ranges_->size() < 2) {
    return;
  }

  auto last = begin();
  auto current = begin();

  // Move to second range
  current++;

  while (current != end()) {
    // Internal methods should ensure that ranges are self-consistent
    MOZ_ASSERT(last->begin() <= last->end());
    MOZ_ASSERT(current->begin() <= current->end());
    // The last range can have moved up to where this one begins.
    MOZ_ASSERT(current->begin() >= last->begin());
    // Check if two adjacent ranges overlap
    if (last->end() > current->begin()) {
      // Assign current iterator
      *current = TaintRange(last->end(), current->end(), current->flow());
    }
    // Check we didn't make an invalid range
    if (current->begin() >= current->end()) {
      current = ranges_->erase(current);
      // Don't need to set last it is still the previous range
    } else {
      last = current;
      current++;
    }
  }
  CHECK_RANGES(ranges_);
}

StringTaint& StringTaint::toBase64() {
  for (auto& range : *this) {
    range.toBase64();
  }
  removeOverlaps();

  return *this;
}

StringTaint& StringTaint::fromBase64() {
  for (auto& range : *this) {
    range.fromBase64();
  }
  removeOverlaps();

  return *this;
}

#ifdef TAINT_DEBUG
void PrintTaint(const StringTaint& taint) {
  for (auto& range : taint) {
    std::cout << "    " << range.begin() << " - " << range.end() << " : "
              << range.flow().source().name() << std::endl;
  }
}

void DumpTaint(const StringTaint& taint,
               std::experimental::source_location location) {
  TaintDebug("Taint Information", location);
  if (!taint.hasTaint()) {
    std::cout << "EmptyTaint" << std::endl;
  }
  for (auto& range : taint) {
    std::cout << "    " << range.begin() << " - " << range.end() << " : "
              << range.flow().source().name() << ":\n";
    DumpTaintFlow(range.flow());
  }
}

void DumpTaintFlow(const TaintFlow& flow) {
  for (auto& node : flow) {
    DumpTaintOperation(node.operation());
  }
}

void DumpTaintOperation(const TaintOperation& operation) {
  std::wstring_convert<std::codecvt_utf8<char16_t>, char16_t> convert;
  std::cout << "\t\t" << operation.name() << "[";
  for (auto& arg : operation.arguments()) {
    std::cout << convert.to_bytes(arg) << ", ";
  }
  std::cout << "]\n";
}

void TaintDebug(std::string_view message,
                std::experimental::source_location location) {
  std::cout << "Tainting Debug Info:" << location.file_name() << ":"
            << location.line() << ":" << location.function_name() << " "
            << message << std::endl;
}
#else
void DumpTaint(const StringTaint& taint) {}

void PrintTaint(const StringTaint& taint) {}
#endif

bool ParseStringTaintForE2E(const std::string& input, StringTaint& taint) {
#if (DEBUG_E2E_TAINTING)
  std::cout << "ParseStringTaintForE2E: " << input << std::endl;
#endif

  json data = json::parse(input, nullptr, false);
  if (data.is_discarded()) {
#if (DEBUG_E2E_TAINTING)
    std::cout << "Error: invalid JSON for taint information" << std::endl;
#endif
    return false;
  }

  if (!data.is_array()) {
#if (DEBUG_E2E_TAINTING)
    std::cout << "Error: malformed taint information" << std::endl;
#endif
    return false;
  }

  uint32_t lastEnd = 0;

  taint.clear();

  for (const auto& elem : data) {
    if (!elem.is_object() ||
        (!elem.contains("begin") || !elem["begin"].is_number_unsigned()) ||
        (!elem.contains("end") || !elem["end"].is_number_unsigned()) ||
        (!elem.contains("source") || !elem["source"].is_string())) {
#if (DEBUG_E2E_TAINTING)
      std::cout << "Error: malformed taint range" << std::endl;
#endif
      return false;
    }

    const uint64_t begin = elem["begin"].get<uint64_t>();
    const uint64_t end = elem["end"].get<uint64_t>();
    if (begin < lastEnd || end <= begin || end > UINT32_MAX) {
#if (DEBUG_E2E_TAINTING)
      std::cout << "Error: Invalid range, empty, too large or not behind the "
                   "previous one"
                << std::endl;
#endif
      return false;
    }

    TaintOperation op(elem["source"].get<std::string>().c_str());
    op.setSource();
    taint.append(TaintRange(begin, end, TaintFlow(op)));
    lastEnd = end;
  }

#if (DEBUG_E2E_TAINTING)
  std::cout << "Done parsing taint. Result: " << std::endl;
  PrintTaint(taint);
#endif

  return true;
}

SafeStringTaint ParseStringTaintForE2E(const std::string& input) {
  SafeStringTaint taint;
  if (!ParseStringTaintForE2E(input, taint)) {
    taint.clear();
  }
  return taint;
}

std::string SerializeStringTaintForE2E(const StringTaint& taint,
                                       bool addSinks) {
  json data = json::array();

  for (const auto& range : taint) {
    json rangeObj;
    rangeObj["begin"] = range.begin();
    rangeObj["end"] = range.end();
    rangeObj["source"] = range.flow().source().name();

    if (addSinks) {
      rangeObj["sink"] = range.flow().head()->operation().name();
    }

    data.push_back(std::move(rangeObj));
  }

  return data.dump();
}
