/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "mozilla/dom/TextEncoder.h"

#include "TaintUTF8.h"
#include "js/friend/BufferTaint.h"
#include "mozilla/ErrorResult.h"
#include "mozilla/dom/TaintedBytes.h"
#include "nsReadableUtils.h"

namespace mozilla::dom {

void TextEncoder::Encode(JSContext* aCx, JS::Handle<JSObject*> aObj,
                         const nsACString& aUtf8String,
                         JS::MutableHandle<JSObject*> aRetval,
                         ErrorResult& aRv) {
  JSAutoRealm ar(aCx, aObj);
  const auto bytes = AsBytes(Span(aUtf8String));
  const SafeStringTaint taint =
      TaintOfBytes(aUtf8String, aUtf8String.Taint(), 0, aUtf8String.Length());
  RememberTaintedBytes(bytes, taint);
  JSObject* outView = Uint8Array::Create(aCx, aUtf8String, aRv);
  if (aRv.Failed()) {
    return;
  }

  aRetval.set(outView);
  TaintNewBytes(outView, taint);
}

void TextEncoder::EncodeInto(JSContext* aCx, JS::Handle<JSString*> aSrc,
                             const Uint8Array& aDst,
                             TextEncoderEncodeIntoResult& aResult,
                             OOMReporter& aError) {
  DebugOnly<size_t> dstLength = 0;
  SafeStringTaint taint;
  auto maybe = aDst.ProcessData(
      [&](const Span<uint8_t>& aData, JS::AutoCheckCannotGC&&) {
        dstLength = aData.Length();
        auto partial = JS_EncodeStringToUTF8BufferPartial(
            aCx, aSrc, AsWritableChars(aData));
        if (partial) {
          const size_t written = std::get<1>(*partial);
          taint = TaintOfBytes({AsChars(aData).data(), written},
                               JS_GetStringTaint(aSrc), 0, written);
          // The page can copy them on in ways that nobody sees, as WebAssembly
          // does in its memory.
          RememberTaintedBytes(aData.To(written), taint);
        }
        return partial;
      });
  if (!maybe) {
    aError.ReportOOM();
    return;
  }
  size_t read;
  size_t written;
  std::tie(read, written) = *maybe;
  MOZ_ASSERT(written <= dstLength);
  aResult.mRead.Construct() = read;
  aResult.mWritten.Construct() = written;
  JS::SetTaintOfBytes(aDst.Obj(), written, taint);
}

void TextEncoder::GetEncoding(nsACString& aEncoding) {
  aEncoding.AssignLiteral("utf-8");
}

}  // namespace mozilla::dom
