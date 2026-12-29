/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_dom_LSStoredInputs_h
#define mozilla_dom_LSStoredInputs_h

#include "nsStringFwd.h"

// Foxhound: the parent process keeps the items of localStorage as plain texts,
// so a value has lost its inputs when the snapshot of the store ends, some
// seconds after the write, and so has the name of the item. These are the last
// items with an input of an attacker in their value or their name that pages of
// this process stored, with their taint, for a read that gives an equal text.
//
// So an equal text that another process stored has the inputs of this one, as
// long as this process has read no other text in between. There are at most
// 1,000 items of 32 MB together with their taint. The oldest ones make room.
namespace mozilla::dom::StoredInputs {

// |aValue| is the new value of the item, a void one for an item without any. A
// name that has inputs keeps them when it is written again. Gives the number of
// items whose inputs were forgotten for a limit.
uint32_t Store(const nsACString& aOrigin, const nsAString& aKey,
               const nsAString& aValue);

void Clear(const nsACString& aOrigin);

// Gives the value that an item has now the taint that it was stored with.
void Restore(const nsACString& aOrigin, const nsAString& aKey,
             nsAString& aValue);

// The same for the name of an item, as a list of the names gives it.
void RestoreName(const nsACString& aOrigin, nsAString& aKey);

}  // namespace mozilla::dom::StoredInputs

#endif  // mozilla_dom_LSStoredInputs_h
