/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "gc/GC.h"  // js::gc::AutoSuppressGC
#include "jit/IonAnalysis.h"
#include "jit/MIRGenerator.h"
#include "jit/MIRGraph.h"
#include "jit/ValueNumbering.h"

#include "jsapi-tests/testJitMinimalFunc.h"
#include "jsapi-tests/tests.h"
#include "vm/JSAtomUtils.h"

#include "vm/JSAtomUtils-inl.h"

using namespace js;
using namespace js::jit;

BEGIN_TEST(testJitFoldsTo_DivReciprocal) {
  MinimalFunc func;
  MBasicBlock* block = func.createEntryBlock();

  // return p / 4.0
  MParameter* p = func.createParameter();
  block->add(p);
  MConstant* c = MConstant::NewDouble(func.alloc, 4.0);
  block->add(c);
  MDiv* div = MDiv::New(func.alloc, p, c, MIRType::Double);
  block->add(div);
  if (!div->typePolicy()->adjustInputs(func.alloc, div)) {
    return false;
  }
  MDefinition* left = div->getOperand(0);
  MReturn* ret = MReturn::New(func.alloc, div);
  block->end(ret);

  if (!func.runGVN()) {
    return false;
  }

  // Test that the div got folded to p * 0.25.
  MDefinition* op = ret->getOperand(0);
  CHECK(op->isMul());
  CHECK(op->getOperand(0) == left);
  CHECK(op->getOperand(1)->isConstant());
  CHECK(op->getOperand(1)->toConstant()->numberToDouble() == 0.25);
  return true;
}
END_TEST(testJitFoldsTo_DivReciprocal)

BEGIN_TEST(testJitFoldsTo_NoDivReciprocal) {
  MinimalFunc func;
  MBasicBlock* block = func.createEntryBlock();

  // return p / 5.0
  MParameter* p = func.createParameter();
  block->add(p);
  MConstant* c = MConstant::NewDouble(func.alloc, 5.0);
  block->add(c);
  MDiv* div = MDiv::New(func.alloc, p, c, MIRType::Double);
  block->add(div);
  if (!div->typePolicy()->adjustInputs(func.alloc, div)) {
    return false;
  }
  MDefinition* left = div->getOperand(0);
  MDefinition* right = div->getOperand(1);
  MReturn* ret = MReturn::New(func.alloc, div);
  block->end(ret);

  if (!func.runGVN()) {
    return false;
  }

  // Test that the div didn't get folded.
  MDefinition* op = ret->getOperand(0);
  CHECK(op->isDiv());
  CHECK(op->getOperand(0) == left);
  CHECK(op->getOperand(1) == right);
  return true;
}
END_TEST(testJitFoldsTo_NoDivReciprocal)

BEGIN_TEST(testJitNotNot) {
  MinimalFunc func;
  MBasicBlock* block = func.createEntryBlock();

  // return Not(Not(p))
  MParameter* p = func.createParameter();
  block->add(p);
  MNot* not0 = MNot::New(func.alloc, p);
  block->add(not0);
  MNot* not1 = MNot::New(func.alloc, not0);
  block->add(not1);
  MReturn* ret = MReturn::New(func.alloc, not1);
  block->end(ret);

  if (!func.runGVN()) {
    return false;
  }

  // Test that the nots did not get folded.
  MDefinition* op = ret->getOperand(0);
  CHECK(op->isNot());
  CHECK(op->getOperand(0)->isNot());
  CHECK(op->getOperand(0)->getOperand(0) == p);
  return true;
}
END_TEST(testJitNotNot)

BEGIN_TEST(testJitNotNotNot) {
  MinimalFunc func;
  MBasicBlock* block = func.createEntryBlock();

  // return Not(Not(Not(p)))
  MParameter* p = func.createParameter();
  block->add(p);
  MNot* not0 = MNot::New(func.alloc, p);
  block->add(not0);
  MNot* not1 = MNot::New(func.alloc, not0);
  block->add(not1);
  MNot* not2 = MNot::New(func.alloc, not1);
  block->add(not2);
  MReturn* ret = MReturn::New(func.alloc, not2);
  block->end(ret);

  if (!func.runGVN()) {
    return false;
  }

  // Test that the nots got folded.
  MDefinition* op = ret->getOperand(0);
  CHECK(op->isNot());
  CHECK(op->getOperand(0) == p);
  return true;
}
END_TEST(testJitNotNotNot)

BEGIN_TEST(testJitNotTest) {
  MinimalFunc func;
  MBasicBlock* block = func.createEntryBlock();
  MBasicBlock* then = func.createBlock(block);
  MBasicBlock* else_ = func.createBlock(block);
  MBasicBlock* exit = func.createBlock(block);

  // MTest(Not(p))
  MParameter* p = func.createParameter();
  block->add(p);
  MNot* not0 = MNot::New(func.alloc, p);
  block->add(not0);
  MTest* test = MTest::New(func.alloc, not0, then, else_);
  block->end(test);

  then->end(MGoto::New(func.alloc, exit));

  else_->end(MGoto::New(func.alloc, exit));

  MReturn* ret = MReturn::New(func.alloc, p);
  exit->end(ret);

  MOZ_ALWAYS_TRUE(exit->addPredecessorWithoutPhis(then));

  if (!func.runGVN()) {
    return false;
  }

  // Test that the not got folded.
  test = block->lastIns()->toTest();
  CHECK(test->getOperand(0) == p);
  CHECK(test->getSuccessor(0) == else_);
  CHECK(test->getSuccessor(1) == then);
  return true;
}
END_TEST(testJitNotTest)

BEGIN_TEST(testJitNotNotTest) {
  MinimalFunc func;
  MBasicBlock* block = func.createEntryBlock();
  MBasicBlock* then = func.createBlock(block);
  MBasicBlock* else_ = func.createBlock(block);
  MBasicBlock* exit = func.createBlock(block);

  // MTest(Not(Not(p)))
  MParameter* p = func.createParameter();
  block->add(p);
  MNot* not0 = MNot::New(func.alloc, p);
  block->add(not0);
  MNot* not1 = MNot::New(func.alloc, not0);
  block->add(not1);
  MTest* test = MTest::New(func.alloc, not1, then, else_);
  block->end(test);

  then->end(MGoto::New(func.alloc, exit));

  else_->end(MGoto::New(func.alloc, exit));

  MReturn* ret = MReturn::New(func.alloc, p);
  exit->end(ret);

  MOZ_ALWAYS_TRUE(exit->addPredecessorWithoutPhis(then));

  if (!func.runGVN()) {
    return false;
  }

  // Test that the nots got folded.
  test = block->lastIns()->toTest();
  CHECK(test->getOperand(0) == p);
  CHECK(test->getSuccessor(0) == then);
  CHECK(test->getSuccessor(1) == else_);
  return true;
}
END_TEST(testJitNotNotTest)

BEGIN_TEST(testJitFoldsTo_UnsignedDiv) {
  MinimalFunc func;
  MBasicBlock* block = func.createEntryBlock();

  // return 1.0 / 0xffffffff
  MConstant* c0 = MConstant::NewInt32(func.alloc, 1);
  block->add(c0);
  MConstant* c1 = MConstant::NewInt32(func.alloc, 0xffffffff);
  block->add(c1);
  MDiv* div = MDiv::New(func.alloc, c0, c1, MIRType::Int32, /*unsignd=*/true);
  block->add(div);
  MReturn* ret = MReturn::New(func.alloc, div);
  block->end(ret);

  if (!func.runGVN()) {
    return false;
  }

  // Test that the div got folded to 0.
  MConstant* op = ret->getOperand(0)->toConstant();
  CHECK(mozilla::NumbersAreIdentical(op->numberToDouble(), 0.0));
  return true;
}
END_TEST(testJitFoldsTo_UnsignedDiv)

BEGIN_TEST(testJitFoldsTo_UnsignedMod) {
  MinimalFunc func;
  MBasicBlock* block = func.createEntryBlock();

  // return 1.0 % 0xffffffff
  MConstant* c0 = MConstant::NewInt32(func.alloc, 1);
  block->add(c0);
  MConstant* c1 = MConstant::NewInt32(func.alloc, 0xffffffff);
  block->add(c1);
  MMod* mod = MMod::New(func.alloc, c0, c1, MIRType::Int32, /*unsignd=*/true);
  block->add(mod);
  MReturn* ret = MReturn::New(func.alloc, mod);
  block->end(ret);

  if (!func.runGVN()) {
    return false;
  }

  // Test that the mod got folded to 1.
  MConstant* op = ret->getOperand(0)->toConstant();
  CHECK(mozilla::NumbersAreIdentical(op->numberToDouble(), 1.0));
  return true;
}
END_TEST(testJitFoldsTo_UnsignedMod)

// Foxhound: the guards of a name that is looked up cost nothing where the code
// itself says that the name carries no taint.
static size_t CountTaintGuards(MBasicBlock* block) {
  size_t count = 0;
  for (MInstructionIterator ins(block->begin()); ins != block->end(); ins++) {
    if (ins->isGuardSpecificUntaintedAtom() || ins->isGuardNotTaintedString() ||
        ins->isGuardUntaintedString()) {
      count++;
    }
  }
  return count;
}

BEGIN_TEST(testJitFoldsTo_GuardSpecificUntaintedAtom) {
  JS::Rooted<JSAtom*> atom(cx, Atomize(cx, "home", 4));
  JS::Rooted<JSAtom*> other(cx, Atomize(cx, "cart", 4));
  CHECK(atom && other);
  gc::AutoSuppressGC suppress(cx);
  for (bool isSame : {true, false}) {
    MinimalFunc func;
    MBasicBlock* block = func.createEntryBlock();
    MConstant* name = MConstant::NewString(func.alloc, isSame ? atom : other);
    block->add(name);
    auto* guard = MGuardSpecificUntaintedAtom::New(func.alloc, name,
                                                   &atom->asOffThreadAtom());
    block->add(guard);
    MReturn* ret = MReturn::New(func.alloc, guard);
    block->end(ret);

    CHECK(func.runGVN());
    CHECK_EQUAL(CountTaintGuards(block), size_t(isSame ? 0 : 1));
    CHECK_EQUAL(ret->getOperand(0) == name, isSame);
  }
  return true;
}
END_TEST(testJitFoldsTo_GuardSpecificUntaintedAtom)

// A guard without a result has to fold to an instruction without one.
BEGIN_TEST(testJitFoldsTo_GuardWithoutTaint) {
  JS::Rooted<JSAtom*> atom(cx, Atomize(cx, "home", 4));
  CHECK(atom);

  enum Key { ConstantString, ConstantInt32, Int32, BoxedConstantString };
  for (Key kind : {ConstantString, ConstantInt32, Int32, BoxedConstantString}) {
    MinimalFunc func;
    MBasicBlock* block = func.createEntryBlock();
    MParameter* p = func.createParameter();
    block->add(p);
    MInstruction* key;
    if (kind == Int32) {
      MUnbox* number =
          MUnbox::New(func.alloc, p, MIRType::Int32, MUnbox::Fallible);
      block->add(number);
      key = MAdd::New(func.alloc, number, number, MIRType::Int32);
    } else if (kind == ConstantInt32) {
      key = MConstant::NewInt32(func.alloc, 1);
    } else {
      key = MConstant::NewString(func.alloc, atom);
    }
    block->add(key);
    if (kind == ConstantString) {
      block->add(MGuardUntaintedString::New(func.alloc, key));
    } else {
      MBox* box = MBox::New(func.alloc, key);
      block->add(box);
      block->add(MGuardNotTaintedString::New(func.alloc, box));
    }
    block->end(MReturn::New(func.alloc, p));

    CHECK(func.runGVN());
    CHECK_EQUAL(CountTaintGuards(block), size_t(0));
  }
  return true;
}
END_TEST(testJitFoldsTo_GuardWithoutTaint)

BEGIN_TEST(testJitFoldsTo_GuardTwice) {
  JS::Rooted<JSAtom*> atom(cx, Atomize(cx, "home", 4));
  CHECK(atom);
  gc::AutoSuppressGC suppress(cx);
  MinimalFunc func;
  MBasicBlock* block = func.createEntryBlock();

  // o.name, which is looked up twice
  MParameter* p = func.createParameter();
  block->add(p);
  MUnbox* object =
      MUnbox::New(func.alloc, p, MIRType::Object, MUnbox::Fallible);
  block->add(object);
  auto* load = MLoadFixedSlot::New(func.alloc, object, 0);
  block->add(load);
  MUnbox* name =
      MUnbox::New(func.alloc, load, MIRType::String, MUnbox::Fallible);
  block->add(name);
  MGuardSpecificUntaintedAtom* guard = nullptr;
  for (int i = 0; i < 2; i++) {
    block->add(MGuardNotTaintedString::New(func.alloc, load));
    block->add(MGuardUntaintedString::New(func.alloc, name));
    guard = MGuardSpecificUntaintedAtom::New(func.alloc, name,
                                             &atom->asOffThreadAtom());
    CHECK(guard->isMovable());
    block->add(guard);
  }
  MReturn* ret = MReturn::New(func.alloc, guard);
  block->end(ret);

  CHECK(func.runGVN());
  CHECK(ret->getOperand(0)->isGuardSpecificUntaintedAtom());
  CHECK_EQUAL(CountTaintGuards(block), size_t(3));

  // The load puts an atom into the slot, so that the next guard is cheap.
  CHECK(MarkLoadsUsedAsPropertyKeys(func.graph));
  CHECK(load->usedAsPropertyKey());
  return true;
}
END_TEST(testJitFoldsTo_GuardTwice)

BEGIN_TEST(testJitFoldsTo_GuardOfKnownString) {
  MinimalFunc func;
  MBasicBlock* block = func.createEntryBlock();

  MParameter* p = func.createParameter();
  block->add(p);
  MUnbox* code = MUnbox::New(func.alloc, p, MIRType::Int32, MUnbox::Fallible);
  block->add(code);
  auto* name = MFromCharCode::New(func.alloc, code);
  block->add(name);
  MBox* box = MBox::New(func.alloc, name);
  block->add(box);
  auto* guard = MGuardNotTaintedString::New(func.alloc, box);
  guard->setDependency(name);
  block->add(guard);
  MReturn* ret = MReturn::New(func.alloc, name);
  block->end(ret);

  // The guard of a value that must be a string needs no test of its type, and
  // stays behind the same store.
  CHECK(func.runGVN());
  size_t count = 0;
  for (MInstructionIterator ins(block->begin()); ins != block->end(); ins++) {
    CHECK(!ins->isGuardNotTaintedString());
    if (ins->isGuardUntaintedString()) {
      count++;
      CHECK(ins->dependency() == name);
    }
  }
  CHECK_EQUAL(count, size_t(1));
  return true;
}
END_TEST(testJitFoldsTo_GuardOfKnownString)
