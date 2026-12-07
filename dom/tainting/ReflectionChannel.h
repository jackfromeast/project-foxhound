/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/*
 * Foxhound: the parent-process side of Wave 4. nsHttpChannel calls these to
 * store a request's parameters, to find them in response headers, and to give
 * the response the candidates its body may reflect. See taint/docs/
 * InputReports.md.
 */

#ifndef mozilla_dom_ReflectionChannel_h
#define mozilla_dom_ReflectionChannel_h

#include "nsStringFwd.h"

class nsIChannel;
class nsILoadInfo;
class nsIURI;

namespace mozilla::dom {

// After the security check and the anti-tracking update of AsyncOpen.
void ReflectionOnOpen(nsIChannel* aChannel);

// For a network response. aLocation is empty unless the status redirects.
void ReflectionOnResponseHeaders(nsIChannel* aChannel,
                                 const nsACString& aLocation,
                                 const nsACString& aRefresh,
                                 const nsACString& aSetCookie);

// Filters the header reflections a redirect carries to its new channel.
void ReflectionOnRedirect(nsIURI* aOldURI, nsIURI* aNewURI,
                          uint32_t aRedirectFlags, nsILoadInfo* aNewLoadInfo);

// Before the listener's OnStartRequest of a final response.
void ReflectionOnStartRequest(nsIChannel* aChannel,
                              const nsACString& aContentType);

}  // namespace mozilla::dom

#endif  // mozilla_dom_ReflectionChannel_h
