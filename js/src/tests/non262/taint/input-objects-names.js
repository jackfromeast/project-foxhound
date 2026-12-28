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

// Whether a name is new is a matter of the object that gets it.
function writesForAnotherObject() {
  class Base {}
  class Child extends Base {
    put(name) { super[name] = 1; }
  }
  const known = String.tainted("home", "location.search");
  const ways = {
    "super": (object, name) => object.put(name),
    "Reflect.set": (object, name) => Reflect.set({}, name, 1, object),
    "Reflect.set to one that has it": (object, name) =>
      Reflect.set({home: 1}, name, 1, object),
  };
  for (const [way, write] of Object.entries(ways)) {
    for (let i = 0; i < 200; i++) {
      const object = new Child();
      object.home = 1;
      write(object, known);
      write(object, query);
      assertNames(object, ["", QUERY], `${way}, a name of the page`);
      const empty = new Child();
      write(empty, known);
      assertNames(empty, ["home: location.search"], way);
    }
  }
}

// A write that makes no name leaves none in the table.
function writesThatMakeNoName() {
  const name = String.tainted("view", "location.search");
  const ways = {
    "a setter": () => new class { set view(value) {} },
    "a name that cannot be written": () =>
      Object.create(Object.freeze({view: 1})),
    "a frozen object": () => Object.freeze({[path]: 1}),
    "a sealed object": () => Object.seal({}),
  };
  for (const [way, make] of Object.entries(ways)) {
    for (const mark of [false, true]) {
      const object = make();
      if (mark && Object.isExtensible(object)) {
        object[hash] = 1;
      }
      for (const write of [() => { "use strict"; object[name] = 1; },
                           () => { Reflect.set(object, name, 1); }]) {
        try {
          write();
        } catch (error) {
          assertEq(error instanceof TypeError, true, way);
        }
      }
      assertEq(Object.hasOwn(object, "view"), false, way);
      if (Object.isExtensible(object)) {
        Object.defineProperty(object, "view", {value: 1, enumerable: true});
        assertNames(object, mark ? [HASH, ""] : [""], way);
      }
    }
  }
}

function copiesHaveTheirOwn() {
  const object = {[path]: 1};
  const copy = {...object};
  copy[query] = 2;
  object[hash] = 3;
  assertNames(object, [PATH, HASH], "the first one");
  assertNames(copy, [PATH, QUERY], "the copy");
}

// A copy has the taint of the names that it got, and nothing of others.
function onlyWhatIsCopied() {
  const message = () =>
    JSON.parse(String.tainted('{"a":1,"0":2}', "location.search"));
  const wanted = ["0: location.search", "a: location.search", ""];
  assertNames({...message(), own: 1}, wanted, "a spread of a whole object");
  assertNames(Object.assign({}, message(), {own: 1}), wanted, "an assign of one");
  assertNames(Object.assign(new class {}(), message(), {own: 1}), wanted,
              "an assign to an object of a class");
  const {a, ...others} = message();
  others.a = 1;
  assertNames(others, ["0: location.search", ""], "a rest of one");
  assertNames({...{...message()}, own: 1}, wanted, "a copy of a copy");

  // An object that has nothing but an index is not empty.
  assertNames({0: 1, ...message()}, ["", "a: location.search"], "a spread");
  assertNames(Object.assign({0: 1}, message()), ["", "a: location.search"],
              "an assign");
  const index = String.tainted("0", "location.search");
  assertNames({0: 1, ...{[index]: 2}}, [""], "a spread of an index");
  assertNames(Object.defineProperties({0: 1}, {[index]: {value: 2}}), [""],
              "defineProperties of an index");

  const object = {own: 1, [path]: 1, [query]: 1};
  const {["/shop/item"]: _, ...rest} = object;
  rest["/shop/item"] = 1;
  assertNames(rest, ["", QUERY, ""], "a name that a rest leaves out");
  delete object["?q=known"];
  const copy = {...object};
  copy["?q=known"] = 1;
  assertNames(copy, ["", PATH, ""], "a name that the first one has no more");
  Object.defineProperty(object, "/shop/item", {enumerable: false});
  const seen = {...object};
  seen["/shop/item"] = 1;
  assertNames(seen, ["", ""], "a name that is not listed");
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

  // A copy of an object with too many has no more than it can tell either.
  const isMarked = object => Object.keys(object).map(name => name.taint.length > 0);
  for (const [way, copy] of Object.entries({
    "a spread": {...full},
    "a spread behind a name": {mine: 1, ...full},
    "a spread with a getter": {
      ...Object.defineProperty(many(257), "own", {get: () => 1, enumerable: true}),
    },
    "an assign": Object.assign({mine: 1}, full),
    "an assign to an object with a name of an input":
      Object.assign({[hash]: 1}, full),
    "a proxy": {mine: 1, ...new Proxy(full, {})},
  })) {
    assertEq(isMarked(copy).every(marked => marked), true, way);
  }
  const {own: _, ...few} = {...many(255), [hash]: 1};
  assertEq(isMarked(few).every(marked => marked), true, "a rest");
  takeFullInputNamesCount();

  // 32 parts of a name.
  const long = "x" + Array(16).fill(path + "-" + query).join("+");
  assertNames({[long]: 1}, [Array(16).fill(`${PATH}, ${QUERY}`).join(", ")],
              "32 parts");
  const [name] = Object.keys({[long + "." + hash + "." + cookie + "."]: 1});
  assertEq(name.taint.length, 32);
  assertEq(partsOf(name).endsWith(", ?q=known.#part.sid-2: document.cookie"),
           true, partsOf(name));
}

// No record shows a name of a cookie, also not when an object has more names
// than it can tell.
function secretsBehindTheLimit() {
  const fill = (object, count, place) => {
    for (let i = 0; i < count; i++) {
      object[i === place ? cookie : hash + i] = 1;
    }
    return object;
  };
  const message = () =>
    JSON.parse(String.tainted('{"type":1}', "location.search"));
  const objects = {
    "the first name": () => fill({}, 300, 0),
    "the last one that fits": () => fill({}, 256, 255),
    "the first one behind": () => fill({}, 257, 256),
    "the last one": () => fill({}, 300, 299),
    "the first name of a message": () => fill(message(), 300, 0),
    "the last name of a message": () => fill(message(), 300, 299),
    "behind a value": () => fill(fill({value: cookie}, 299, -1), 1, 0),
    "an assign": () => Object.assign(fill({}, 300, -1), {[cookie]: 1}),
    "an assign of a message": () =>
      Object.assign(fill({}, 300, -1), fill(message(), 1, 0)),
    "a copy": () => ({own: 1, ...fill({}, 300, 0)}),
    "a copy of a message": () => ({...fill(message(), 1, 0), ...fill({}, 300, -1)}),
  };
  setInputLookupsEnabled(true);
  try {
    for (const [what, make] of Object.entries(objects)) {
      const object = make();
      const names = Object.keys(object);
      assertEq(partsOf(names.find(name => name === "sid-2")), COOKIE, what);
      const table = {home: 1};
      setInputRecording(true);
      for (const name of names) {
        object[name];
        name in object;
        table[name];
      }
      const records = drainInputRecords();
      setInputRecording(false);
      assertEq(JSON.stringify(records).includes("sid-2"), false, what);
    }
  } finally {
    setInputRecording(false);
    setInputLookupsEnabled(false);
  }
}

// A name that was deleted is a new one when it comes again.
function namesThatComeAgain() {
  const object = {[String.tainted("home", "location.search")]: 1};
  delete object.home;
  object[String.tainted("home", "location.hash")] = 1;
  assertNames(object, ["home: location.hash"], "a write");
  delete object.home;
  Object.assign(object, {[String.tainted("home", "window.name")]: 1});
  assertNames(object, ["home: window.name"], "an assign");
}

// The engine throws the tables of the names of large objects away when memory
// is short. A listing makes them again, and does not look for each name in all.
function listingAfterACollection() {
  const count = 60000;
  const make = first => {
    const object = {[first]: 1};
    for (let i = 0; i < count; i++) {
      object["name" + i] = i;
    }
    return object;
  };
  const list = object => {
    let best = Infinity;
    for (let i = 0; i < 3; i++) {
      gc(undefined, "shrinking");
      const start = performance.now();
      let marks = 0;
      for (const name in object) {
        marks += name.taint.length;
      }
      best = Math.min(best, performance.now() - start);
      assertEq(marks, object.own ? 0 : 1);
    }
    return best;
  };
  const plain = list(make("own"));
  const marked = list(make(hash));
  assertEq(marked < 10 * plain + 20, true, `${marked} ms, and ${plain} without`);
}

// Without memory for a list, too many names count as an input's, and the loss
// is told.
function noMemory() {
  if (typeof oomAtAllocation !== "function") {
    return;
  }
  const inputs = [path, query, hash, referrer, windowName, stored];
  const object = {own: 1};
  for (const input of inputs) {
    object[input] = 1;
  }
  takeFullInputNamesCount();
  for (const [way, namesOf] of Object.entries({
    "a listing": object => Object.keys(object),
    "a copy": object => Object.keys(Object.assign({mine: 1}, object)),
  })) {
    for (let i = 1; ; i++) {
      let names;
      oomAtAllocation(i);
      try {
        names = namesOf(object);
      } catch (error) {
        assertEq(error, "out of memory", way);
      }
      const failed = resetOOMFailure();
      const lost = takeFullInputNamesCount();
      if (names) {
        const marked = names.filter(name => name.taint.length > 0);
        assertEq(marked.filter(name => inputs.includes(name)).length,
                 inputs.length, `${way}, allocation ${i}`);
        assertEq(lost > 0, marked.length > inputs.length,
                 `${way}, allocation ${i}`);
      }
      if (!failed) {
        break;
      }
    }
  }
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
writesForAnotherObject();
writesThatMakeNoName();
copiesHaveTheirOwn();
onlyWhatIsCopied();
prototypes();
objectsOfAnInput();
limits();
secretsBehindTheLimit();
namesThatComeAgain();
listingAfterACollection();
noMemory();
hotCode();
garbage();

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
