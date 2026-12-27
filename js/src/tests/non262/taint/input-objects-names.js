// |reftest| skip-if(!xulRuntime.shell) -- needs setInputObjectsEnabled
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// An object knows which of its names an input wrote. When the page reads one
// back, each character tells the input that wrote it, and those of the page have
// no taint.

setInputObjectsEnabled(true);

const path = String.tainted("/shop/item", "location.pathname");
const query = String.tainted("?q=known", "location.search");
const hash = String.tainted("#part", "location.hash");
const referrer = String.tainted("https://r.test/", "document.referrer");
const windowName = String.tainted("frame", "window.name");
const stored = String.tainted("id-1", "localStorage.getItem");
const cookie = String.tainted("sid-2", "document.cookie");

// The tainted parts of |text|, each with the source that its flow starts with.
// Parts that touch each other and have the same source are one.
function partsOf(text) {
  const parts = [];
  for (const {begin, end, flow} of text.taint) {
    const source = flow[flow.length - 1].operation;
    const last = parts.at(-1);
    if (last && last.source === source && last.end === begin) {
      last.end = end;
    } else {
      parts.push({begin, end, source});
    }
  }
  return parts.map(({begin, end, source}) =>
    `${text.slice(begin, end)}: ${source}`).join(", ");
}

const LISTINGS = {
  "Object.keys": object => Object.keys(object),
  "Object.keys in a loop": object => {
    const names = [];
    for (const name of Object.keys(object)) {
      names.push(name);
    }
    return names;
  },
  "Object.entries": object => Object.entries(object).map(([name]) => name),
  "Object.getOwnPropertyNames": object => Object.getOwnPropertyNames(object),
  "Reflect.ownKeys": object => Reflect.ownKeys(object),
  "for...in": object => {
    const names = [];
    for (const name in object) {
      names.push(name);
    }
    return names;
  },
};

// |wanted| has the parts of each name of |object|.
function assertNames(object, wanted, label) {
  for (const [listing, namesOf] of Object.entries(LISTINGS)) {
    assertEq(namesOf(object).map(partsOf).join(" | "), wanted.join(" | "),
             `${label}, ${listing}`);
  }
}

const PATH = "/shop/item: location.pathname";
const QUERY = "?q=known: location.search";
const HASH = "#part: location.hash";
const COOKIE = "sid-2: document.cookie";

function waysToMakeAName() {
  const address = "https://a.test" + path + query + "!";
  const parts = `${PATH}, ${QUERY}`;
  assertEq(partsOf(address), parts);

  assertNames({[address]: 1}, [parts], "a computed name");
  const written = {};
  written[address] = 1;
  assertNames(written, [parts], "an assignment");
  const counted = {};
  counted[address] ??= 0;
  counted[address]++;
  counted[address] += 1;
  assertNames(counted, [parts], "a counter");
  assertNames(Object.fromEntries([[address, 1]]), [parts], "fromEntries");
  assertNames(Object.groupBy([1], () => address), [parts], "groupBy");
  const reflected = {};
  Reflect.set(reflected, address, 1);
  assertNames(reflected, [parts], "Reflect.set");
  const received = {};
  Reflect.set({}, address, 1, received);
  assertNames(received, [parts], "Reflect.set on another object");
  assertNames({get [address]() { return 1; }}, [parts], "a getter");
  assertNames({[address]() {}}, [parts], "a method");
  const defined = {};
  Object.defineProperty(defined, address, {value: 1, enumerable: true});
  assertNames(defined, [parts], "defineProperty");
  assertNames(Object.defineProperties({}, {[address]: {value: 1, enumerable: true}}),
              [parts], "defineProperties");
  assertNames({[{toString: () => address}]: 1}, [parts], "an object as the key");
  assertNames({[String.tainted("7", "location.hash")]: 1}, ["7: location.hash"],
              "an index");
}

// Of names that the page writes itself, and of those of several inputs.
function severalNames() {
  const wanted = ["", PATH, QUERY, `${HASH}, ${QUERY}`, "", COOKIE,
                  "id-1: localStorage.getItem"];
  const names = ["own", path, query, hash + "-" + query, "other", cookie, stored];
  const ways = {
    "computed names": () => ({
      own: 1, [path]: 1, [query]: 1, [hash + "-" + query]: 1, other: 1,
      [cookie]: 1, [stored]: 1,
    }),
    "assignments": () => {
      const object = {};
      for (const name of names) {
        object[name] = 1;
      }
      return object;
    },
    "after a value": () => {
      const object = {plain: windowName};
      delete object.plain;
      for (const name of names) {
        object[name] = 1;
      }
      return object;
    },
    "fromEntries": () => Object.fromEntries(names.map(name => [name, 1])),
  };
  for (const [way, make] of Object.entries(ways)) {
    const object = make();
    assertNames(object, wanted, way);
    assertNames({...object}, wanted, `a spread, ${way}`);
    assertNames(Object.assign({}, object), wanted, `an assign, ${way}`);
    const {own, ...rest} = object;
    assertNames(rest, wanted.slice(1), `a rest, ${way}`);
    assertNames({first: 1, ...object, last: 1}, ["", ...wanted, ""],
                `a spread between names, ${way}`);
  }
  // In any order. The flow of a cookie does not take the place of another one.
  for (const [first, second, ...parts] of [[query, cookie, QUERY, COOKIE],
                                           [cookie, query, COOKIE, QUERY]]) {
    assertNames({[first]: 1, [second]: 1}, parts, "two names");
  }
}

// A name belongs to whoever wrote it first.
function namesOfThePage() {
  const known = String.tainted("home", "location.search");
  const object = {home: 1};
  object[known] = 2;
  object[query] = 3;
  assertNames(object, ["", QUERY], "a write to a name of the page");
  assertEq(object.home, 2);
  object[query] = 4;
  object["?q=known"] = 5;
  assertNames(object, ["", QUERY], "the page writes to a name of an input");

  const defaults = () => ({home: 1, cart: 2});
  const parsed = {[known]: 3, [query]: 4};
  assertNames({...defaults(), ...parsed}, ["", "", QUERY], "defaults by spread");
  assertNames(Object.assign(defaults(), parsed), ["", "", QUERY],
              "defaults by assign");
  assertNames(Object.assign({}, parsed, defaults()),
              ["home: location.search", QUERY, ""], "defaults behind");
  assertNames(Object.defineProperties({home: 1},
                                      {[known]: {value: 3},
                                       [query]: {value: 1, enumerable: true}}),
              ["", QUERY], "defineProperties");
}

function copiesHaveTheirOwn() {
  const object = {[path]: 1};
  const copy = {...object};
  copy[query] = 2;
  object[hash] = 3;
  assertNames(object, [PATH, HASH], "the first one");
  assertNames(copy, [PATH, QUERY], "the copy");
}

function prototypes() {
  const parent = {[path]: 1, own: 2};
  const child = Object.create(parent);
  child.mine = 3;
  child[query] = 4;
  const loop = LISTINGS["for...in"];
  assertEq(loop(child).map(partsOf).join(" | "), ["", QUERY, PATH, ""].join(" | "));
  assertEq(Object.keys(child).map(partsOf).join(" | "), ["", QUERY].join(" | "));
  // A name that both have is that of the child.
  const known = String.tainted("own", "location.hash");
  const both = Object.setPrototypeOf({own: 1, [hash]: 1}, {[known]: 1, [path]: 2});
  assertEq(loop(both).map(partsOf).join(" | "), ["", HASH, PATH].join(" | "));
}

// An input wrote all of a message or of a parsed text.
function objectsOfAnInput() {
  const parsed = JSON.parse(String.tainted('{"a":1,"b":2}', "location.search"));
  parsed.own = 1;
  parsed[hash] = 1;
  assertNames(parsed, ["a: location.search", "b: location.search",
                       "own: location.search", HASH], "a parsed text");
  // Its names beside those of the page.
  assertNames({b: 0, c: 0, ...parsed},
              ["", "", "a: location.search", "own: location.search", HASH],
              "a spread");
}

function limits() {
  const many = count => {
    const object = {own: 1};
    for (let i = 0; i < count; i++) {
      object[path + "/" + i] = i;
    }
    return object;
  };
  const wanted = count => ["", ...Array(count).fill(PATH)];
  takeFullInputNamesCount();
  assertNames(many(256), wanted(256), "as many as fit");
  assertEq(takeFullInputNamesCount(), 0);

  // With one more, each name counts as one of an input, and the loss is told.
  const full = many(257);
  assertEq(takeFullInputNamesCount(), 1);
  assertNames(full, ["own: location.pathname",
                     ...Array.from({length: 257}, (_, i) =>
                       `/shop/item/${i}: location.pathname`)], "too many");
  full[path + "/more"] = 1;
  assertEq(takeFullInputNamesCount(), 0);
  // A copy into an object with names of its own.
  assertEq(partsOf(Object.keys({mine: 1, ...many(256)})[0]), "");
  assertEq(takeFullInputNamesCount(), 0);

  // 32 parts of a name.
  const long = "x" + Array(16).fill(path + "-" + query).join("+");
  assertNames({[long]: 1}, [Array(16).fill(`${PATH}, ${QUERY}`).join(", ")],
              "32 parts");
  const [name] = Object.keys({[long + "." + hash + "." + cookie + "."]: 1});
  assertEq(name.taint.length, 32);
  assertEq(partsOf(name).endsWith(", ?q=known.#part.sid-2: document.cookie"),
           true, partsOf(name));
}

// Places that the compilers know, with names of the page and of inputs in turn.
function hotCode() {
  const write = (object, name) => { object[name] = 1; };
  const literal = name => ({own: 1, [name]: 1});
  const names = ["home", String.tainted("home", "location.search"), "7",
                 String.tainted("7", "location.search")];
  for (let i = 0; i < 2000; i++) {
    const name = names[i & 3];
    const count = i & 1;
    const object = {};
    write(object, name);
    let marks = 0;
    for (const key in object) {
      marks += key.taint.length;
    }
    for (const key of Object.keys(literal(name))) {
      marks += key.taint.length;
    }
    assertEq(marks, 2 * count, `round ${i}`);
  }
}

function garbage() {
  const objects = [];
  for (let i = 0; i < 200; i++) {
    objects.push({own: 1, [path + "/" + i]: 1});
  }
  gc();
  minorgc();
  for (let i = 0; i < 200; i++) {
    assertEq(Object.keys(objects[i]).map(partsOf).join(" | "), ` | ${PATH}`);
  }
}

waysToMakeAName();
severalNames();
namesOfThePage();
copiesHaveTheirOwn();
prototypes();
objectsOfAnInput();
limits();
hotCode();
garbage();

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
