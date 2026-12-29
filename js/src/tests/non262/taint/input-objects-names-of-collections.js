// |reftest| skip-if(!xulRuntime.shell) -- needs setInputObjectsEnabled
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A Map and a Set know which of their strings an input wrote. When the page reads
// one back, each character tells the input that wrote it, and those of the page
// have no taint.

setInputObjectsEnabled(true);

const path = String.tainted("/shop/item", "location.pathname");
const query = String.tainted("?q=known", "location.search");
const hash = String.tainted("#part", "location.hash");
const stored = String.tainted("id-1", "localStorage.getItem");
const cookie = String.tainted("sid-2", "document.cookie");

const PATH = "/shop/item: location.pathname";
const QUERY = "?q=known: location.search";
const HASH = "#part: location.hash";
const COOKIE = "sid-2: document.cookie";

// The tainted parts of |text|, each with the source that its flow starts with.
const partsOf = text => typeof text !== "string" ? "" :
  text.taint.map(({begin, end, flow}) =>
    `${text.slice(begin, end)}: ${flow.at(-1).operation}`).join(", ");

const LISTINGS = {
  "keys()": collection => [...collection.keys()],
  "forEach": collection => {
    const keys = [];
    collection.forEach((_, key) => keys.push(key));
    return keys;
  },
  "a loop": collection => {
    const keys = [];
    for (const item of collection) {
      keys.push(collection instanceof Map ? item[0] : item);
    }
    return keys;
  },
  "a loop that takes the pairs apart": collection => {
    const keys = [];
    for (const [key] of collection.entries()) {
      keys.push(key);
    }
    return keys;
  },
  "Array.from": collection => Array.from(collection.keys()),
};

// |wanted| has the parts of each key of |collection|.
function assertKeys(collection, wanted, label) {
  for (const [listing, keysOf] of Object.entries(LISTINGS)) {
    assertEq(keysOf(collection).map(partsOf).join(" | "), wanted.join(" | "),
             `${label}, ${listing}`);
  }
}

const put = (collection, key) =>
  collection instanceof Map ? collection.set(key, 1) : collection.add(key);

const WAYS = {
  "Map.set": keys => keys.reduce((map, key) => map.set(key, 1), new Map()),
  "new Map": keys => new Map(keys.map(key => [key, 1])),
  "new Map of an iterator": keys => new Map(keys.map(key => [key, 1]).values()),
  "Map.getOrInsert": keys => {
    const map = new Map();
    keys.forEach(key => map.getOrInsert(key, 1));
    return map;
  },
  "Map.getOrInsertComputed": keys => {
    const map = new Map();
    keys.forEach(key => map.getOrInsertComputed(key, () => 1));
    return map;
  },
  "Map.groupBy": keys => Map.groupBy(keys, key => key),
  "a class of Map": keys => new (class extends Map {})(keys.map(key => [key, 1])),
  "Set.add": keys => keys.reduce((set, key) => set.add(key), new Set()),
  "new Set": keys => new Set(keys),
  "new Set of an iterator": keys => new Set(keys.values()),
};

function severalKeys() {
  const address = "https://a.test" + path + query + "!";
  const keys = ["own", path, query, hash + "-" + query, 7, "other", cookie,
                address, null, stored];
  const wanted = ["", PATH, QUERY, `${HASH}, ${QUERY}`, "", "", COOKIE,
                  `${PATH}, ${QUERY}`, "", "id-1: localStorage.getItem"];
  const few = new Set(["own", "?q=known"]);
  for (const [way, make] of Object.entries(WAYS)) {
    const collection = make(keys);
    assertKeys(collection, wanted, way);
    assertEq(collection.has("https://a.test/shop/item?q=known!"), true, way);
    assertEq(collection.has("/shop/item"), true, way);
    const {constructor} = collection instanceof Map ? new Map() : new Set();
    assertKeys(new constructor(collection), wanted, `a copy, ${way}`);
    assertKeys(new constructor([...collection]), wanted, `a list, ${way}`);
    if (collection instanceof Set) {
      assertKeys(new Set(["own"]).union(collection), wanted, `union, ${way}`);
      assertKeys(collection.intersection(few), ["", QUERY], `intersection, ${way}`);
      assertKeys(few.intersection(collection), ["", QUERY], `turned round, ${way}`);
      const others = wanted.filter((_, i) => i !== 0 && i !== 2);
      assertKeys(collection.difference(few), others, `difference, ${way}`);
      assertKeys(collection.symmetricDifference(few), others,
                 `symmetricDifference, ${way}`);
    }
    // In any order. The flow of a cookie does not take the place of another one.
    assertKeys(make([query, cookie]), [QUERY, COOKIE], way);
    assertKeys(make([cookie, query]), [COOKIE, QUERY], way);
  }
}

// Of equal keys the first one stays, and with it whose it is.
function keysOfThePage() {
  const known = String.tainted("home", "location.search");
  for (const [way, make] of Object.entries(WAYS)) {
    const collection = make(["home", known, query, "?q=known"]);
    assertKeys(collection, ["", QUERY], way);
    put(collection, known);
    put(collection, "?q=known");
    assertKeys(collection, ["", QUERY], `a later write, ${way}`);
    // The input could have been another key, unless it was only looked up.
    assertEq(isInputObject(make(["home", known])), !way.includes("getOrInsert"),
             way);
  }
  assertKeys(new Set(["home"]).union(new Set([known, query])), ["", QUERY],
             "a union");
}

function keysThatGo() {
  for (const make of [WAYS["new Map"], WAYS["new Set"]]) {
    const collection = make(["own", path, query + hash, hash]);
    const copy = new collection.constructor(collection);
    assertEq(collection.delete("/shop/item"), true);
    assertKeys(collection, ["", `${QUERY}, ${HASH}`, HASH], "after delete");
    put(collection, "/shop/item");
    assertKeys(collection, ["", `${QUERY}, ${HASH}`, HASH, ""],
               "the page puts it back");
    collection.delete("/shop/item");
    put(collection, path);
    assertKeys(collection, ["", `${QUERY}, ${HASH}`, HASH, PATH],
               "an input puts it back");
    assertEq(collection.delete("none"), false);
    collection.clear();
    for (const key of ["/shop/item", "?q=known", query + "x"]) {
      put(collection, key);
    }
    assertKeys(collection, ["", "", QUERY], "after clear");
    assertKeys(copy, ["", PATH, `${QUERY}, ${HASH}`, HASH],
               "the copy keeps its own");
  }
  // The table does not grow when keys come and go.
  takeFullInputNamesCount();
  const cache = new Map();
  for (let i = 0; i < 5000; i++) {
    cache.set(path + "/" + i + query, i);
    if (i >= 10) {
      cache.delete("/shop/item/" + (i - 10) + "?q=known");
    }
  }
  assertEq(takeFullInputNamesCount(), 0);
  assertKeys(cache, Array(10).fill(`${PATH}, ${QUERY}`), "a small cache");
}

function limits() {
  const map = new Map([["own", 1]]);
  for (let i = 0; i < 256; i++) {
    map.set(path + i, i);
  }
  assertEq(takeFullInputNamesCount(), 0);
  assertEq(partsOf([...map.keys()][0]), "");
  // With one more, each key counts as one of an input, and the loss is told.
  map.set(path, 1);
  assertEq(takeFullInputNamesCount(), 1);
  assertEq(partsOf([...map.keys()][0]), "own: location.pathname");
  map.clear();
  map.set("own", 1).set(query, 1);
  assertKeys(map, ["", QUERY], "after clear there is room");
}

// Places that the compilers know, with keys of the page and of inputs in turn.
function hotCode() {
  const known = String.tainted("home", "location.search");
  const marks = [0, 0];
  const maps = [new Map([["own", 1], ["home", 1]]),
                new Map([["own", 1], [known, 1]])];
  const sets = maps.map(map => new Set(map.keys()));
  for (let i = 0; i < 6000; i++) {
    for (const [key] of maps[i & 1]) {
      marks[i & 1] += key.taint.length;
    }
    for (const key of sets[i & 1]) {
      marks[i & 1] += key.taint.length;
    }
  }
  assertEq(marks.join(), "0,6000");
  const add = (map, set, key) => { map.set(key, 1); set.add(key); };
  for (let i = 0; i < 3000; i++) {
    const [map, set] = [new Map([["own", 1]]), new Set(["own"])];
    add(map, set, i & 1 ? known : "home");
    const count = [...map.keys(), ...set].filter(key => key.taint.length).length;
    assertEq(count, i & 1 ? 2 : 0, `round ${i}`);
  }
}

function garbage() {
  const maps = Array.from({length: 200}, (_, i) =>
    new Map([["own", 1], [path + i, 1], [{}, 1]]));
  gc();
  minorgc();
  for (const map of maps) {
    assertEq([...map.keys()].map(partsOf).join(" | "), ` | ${PATH} | `);
    map.delete([...map.keys()][1]);
    map.set([...maps[0].keys()][0], 1);
  }
}

severalKeys();
keysOfThePage();
keysThatGo();
limits();
hotCode();
garbage();

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
