/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */
/*
 * Modifications Copyright SAP SE. 2019-2021.  All rights reserved.
 */

/**
 * This is not a generated file. It contains common utility functions
 * invoked from the JavaScript code generated from IDL interfaces.
 * The goal of the utility functions is to cut down on the size of
 * the generated code itself.
 */

#include "nsJSUtils.h"

#include <utility>

#include "MainThreadUtils.h"
#include "js/ArrayBuffer.h"
#include "js/ComparisonOperators.h"
#include "js/CompilationAndEvaluation.h"
#include "js/CompileOptions.h"
#include "js/Date.h"
#include "js/EnvironmentChain.h"
#include "js/GCVector.h"
#include "js/HeapAPI.h"
#include "js/Modules.h"
#include "js/RootingAPI.h"
#include "js/SourceText.h"
#include "js/TypeDecls.h"
#include "js/experimental/TypedData.h"
#include "jsfriendapi.h"
#include "mozilla/CycleCollectedJSContext.h"
#include "mozilla/ProfilerLabels.h"
#include "mozilla/dom/BindingUtils.h"
#include "mozilla/dom/DOMString.h"
#include "mozilla/dom/Element.h"
#include "mozilla/dom/ScriptSettings.h"
#include "nsContentUtils.h"
#include "nsDebug.h"
#include "nsGlobalWindowInner.h"
#include "nsINode.h"
#include "nsString.h"
#include "nsTPromiseFlatString.h"
#include "nscore.h"
#include "prenv.h"

#if !defined(DEBUG) && !defined(MOZ_ENABLE_JS_DUMP)
#  include "mozilla/StaticPrefs_browser.h"
#endif

using namespace mozilla;
using namespace mozilla::dom;

uint64_t nsJSUtils::GetCurrentlyRunningCodeInnerWindowID(JSContext* aContext) {
  if (!aContext) return 0;

  nsGlobalWindowInner* win = xpc::CurrentWindowOrNull(aContext);
  return win ? win->WindowID() : 0;
}

nsresult nsJSUtils::UpdateFunctionDebugMetadata(
    AutoJSAPI& jsapi, JS::Handle<JSObject*> aFun, JS::CompileOptions& aOptions,
    JS::Handle<JSString*> aElementAttributeName,
    JS::Handle<JS::Value> aPrivateValue) {
  JSContext* cx = jsapi.cx();

  JS::Rooted<JSFunction*> fun(cx, JS_GetObjectFunction(aFun));
  if (!fun) {
    return NS_ERROR_FAILURE;
  }

  JS::Rooted<JSScript*> script(cx, JS_GetFunctionScript(cx, fun));
  if (!script) {
    return NS_OK;
  }

  JS::InstantiateOptions instantiateOptions(aOptions);
  if (!JS::UpdateDebugMetadata(cx, script, instantiateOptions, aPrivateValue,
                               aElementAttributeName, nullptr, nullptr)) {
    return NS_ERROR_FAILURE;
  }
  return NS_OK;
}

nsresult nsJSUtils::CompileFunction(AutoJSAPI& jsapi,
                                    const JS::EnvironmentChain& aEnvChain,
                                    JS::CompileOptions& aOptions,
                                    const nsACString& aName, uint32_t aArgCount,
                                    const char** aArgArray,
                                    const nsAString& aBody,
                                    JSObject** aFunctionObject) {
  JSContext* cx = jsapi.cx();
  MOZ_ASSERT(js::GetContextRealm(cx));
  MOZ_ASSERT_IF(aEnvChain.length() != 0,
                js::IsObjectInContextCompartment(aEnvChain.chain()[0], cx));

  // Do the junk Gecko is supposed to do before calling into JSAPI.
  for (size_t i = 0; i < aEnvChain.length(); ++i) {
    JS::ExposeObjectToActiveJS(aEnvChain.chain()[i]);
  }

  // Compile.
  const nsPromiseFlatString& flatBody = PromiseFlatString(aBody);

  JS::SourceText<char16_t> source;
  if (!source.init(cx, flatBody.get(), flatBody.Length(),
                   JS::SourceOwnership::Borrowed)) {
    return NS_ERROR_FAILURE;
  }

  JS::Rooted<JSFunction*> fun(
      cx, JS::CompileFunction(cx, aEnvChain, aOptions,
                              PromiseFlatCString(aName).get(), aArgCount,
                              aArgArray, source));
  if (!fun) {
    return NS_ERROR_FAILURE;
  }

  *aFunctionObject = JS_GetFunctionObject(fun);
  return NS_OK;
}

/* static */
bool nsJSUtils::IsScriptable(JS::Handle<JSObject*> aEvaluationGlobal) {
  return xpc::Scriptability::AllowedIfExists(aEvaluationGlobal);
}

static bool AddEnvChainItem(JSContext* aCx, nsINode* aNode,
                            JS::EnvironmentChain& aEnvChain) {
  JS::Rooted<JS::Value> val(aCx);
  if (!GetOrCreateDOMReflector(aCx, aNode, &val)) {
    return false;
  }

  if (!aEnvChain.append(&val.toObject())) {
    return false;
  }

  return true;
}

/* static */
bool nsJSUtils::GetEnvironmentChainForElement(JSContext* aCx, Element* aElement,
                                              JS::EnvironmentChain& aEnvChain) {
  for (nsINode* cur = aElement; cur; cur = cur->GetScopeChainParent()) {
    if (!AddEnvChainItem(aCx, cur, aEnvChain)) {
      return false;
    }
  }

  return true;
}

/* static */
void nsJSUtils::ResetTimeZone() { JS::ResetTimeZone(); }

/* static */
bool nsJSUtils::DumpEnabled() {
#ifdef FUZZING
  static bool mozFuzzDebug = !!PR_GetEnv("MOZ_FUZZ_DEBUG");
  // We also want to dump in automation so mochitests can run.
  return mozFuzzDebug || xpc::IsInAutomation();
#endif

#if defined(DEBUG) || defined(MOZ_ENABLE_JS_DUMP)
  return true;
#else
  return StaticPrefs::browser_dom_window_dump_enabled();
#endif
}

namespace {

// The UTF-8 length of the code unit at aIndex, counting a surrogate pair as 4
// bytes on its first unit and 0 on its second, and a lone surrogate as the 3
// bytes of U+FFFD.
uint32_t UTF8Length(const char16_t* aChars, size_t aLength, size_t aIndex) {
  char16_t c = aChars[aIndex];
  if (c < 0x80) {
    return 1;
  }
  if (c < 0x800) {
    return 2;
  }
  if (NS_IS_HIGH_SURROGATE(c) && aIndex + 1 < aLength &&
      NS_IS_LOW_SURROGATE(aChars[aIndex + 1])) {
    return 4;
  }
  if (NS_IS_LOW_SURROGATE(c) && aIndex > 0 &&
      NS_IS_HIGH_SURROGATE(aChars[aIndex - 1])) {
    return 0;
  }
  return 3;
}

uint32_t UTF8Length(const JS::Latin1Char* aChars, size_t, size_t aIndex) {
  return aChars[aIndex] < 0x80 ? 1 : 2;
}

template <typename CharT>
SafeStringTaint UTF8Taint(const CharT* aChars, size_t aLength,
                          const StringTaint& aTaint) {
  SafeStringTaint result;
  size_t index = 0;
  uint32_t offset = 0;
  for (const TaintRange& range : aTaint) {
    for (; index < range.begin() && index < aLength; index++) {
      offset += UTF8Length(aChars, aLength, index);
    }
    uint32_t begin = offset;
    for (; index < range.end() && index < aLength; index++) {
      offset += UTF8Length(aChars, aLength, index);
    }
    result.append(TaintRange(begin, offset, range.flow()));
  }
  return result;
}

}  // namespace

bool nsJSUtils::AssignUTF8Taint(JSContext* aCx, JSString* aSource,
                                nsACString& aDest) {
  const StringTaint& taint = JS_GetStringTaint(aSource);
  if (!taint.hasTaint() || aDest.Length() == JS::GetStringLength(aSource)) {
    aDest.AssignTaint(taint);
    return true;
  }
  JS::Rooted<JSString*> source(aCx, aSource);
  JSLinearString* linear = JS_EnsureLinearString(aCx, source);
  if (!linear) {
    return false;
  }
  JS::AutoCheckCannotGC nogc;
  size_t length = JS::GetLinearStringLength(linear);
  if (JS::LinearStringHasLatin1Chars(linear)) {
    aDest.AssignTaint(UTF8Taint(JS::GetLatin1LinearStringChars(nogc, linear),
                                length, JS_GetStringTaint(linear)));
  } else {
    aDest.AssignTaint(UTF8Taint(JS::GetTwoByteLinearStringChars(nogc, linear),
                                length, JS_GetStringTaint(linear)));
  }
  return true;
}

JSObject* nsJSUtils::MoveBufferAsUint8Array(
    JSContext* aCx, size_t aSize,
    UniquePtr<uint8_t[], JS::FreePolicy> aBuffer) {
  JS::Rooted<JSObject*> arrayBuffer(
      aCx, JS::NewArrayBufferWithContents(aCx, aSize, std::move(aBuffer)));
  if (!arrayBuffer) {
    return nullptr;
  }

  return JS_NewUint8ArrayWithBuffer(aCx, arrayBuffer, 0,
                                    static_cast<int64_t>(aSize));
}

//
// nsDOMJSUtils.h
//

template <typename T>
bool nsTAutoJSString<T>::init(const JS::Value& v) {
  // Note: it's okay to use danger::GetJSContext here instead of AutoJSAPI,
  // because the init() call below is careful not to run script (for instance,
  // it only calls JS::ToString for non-object values).
  JSContext* cx = danger::GetJSContext();
  if (!init(cx, v)) {
    JS_ClearPendingException(cx);
    return false;
  }
  return true;
}

template bool nsTAutoJSString<char16_t>::init(const JS::Value&);
template bool nsTAutoJSString<char>::init(const JS::Value&);