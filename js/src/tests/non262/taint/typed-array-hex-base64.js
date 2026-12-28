// The marks of bytes go onto the text that stands for them, and back.

const T = (text, source = "location.hash") => String.tainted(text, source);

// The places with an input, as "begin-end source", and those of one source that
// lie side by side as one.
function marks(text) {
  const places = [];
  for (const {begin, end, flow} of text.taint) {
    const source = flow.at(-1).operation;
    const last = places.at(-1);
    if (last?.end === begin && last.source === source) {
      last.end = end;
    } else {
      places.push({begin, end, source});
    }
  }
  return places.map(({begin, end, source}) => `${begin}-${end} ${source}`).join();
}

const steps = text => text.taint[0].flow.map(({operation}) => operation)
  .filter(name => name.startsWith("Uint8Array.")).join();

function check(text, chars, wanted, what) {
  assertEq(`${text}`, chars, `${what}: the text`);
  assertEq(marks(text), wanted, `${what}: the marks`);
}

// "own", an input of two bytes, and "ee".
const HEX = `6f776e${T("6f6e")}6565`;
const BASE64 = "b3dub25lZQ==";
const decoded = () => Uint8Array.fromHex(HEX);

function testHex() {
  check(decoded().toHex(), HEX, "6-10 location.hash", "there and back");
  check(decoded().slice(4).toHex(), "6e6565", "0-2 location.hash", "a part");
  check(decoded().subarray(3, 4).toHex(), "6f", "0-2 location.hash", "a single byte");
  check(new Uint8Array(decoded().buffer).toHex(), HEX, "6-10 location.hash", "another view");
  check(Uint8Array.fromHex("AB" + T("Cd") + "eF").toHex(), "abcdef", "2-4 location.hash", "in capital letters");
  check(Uint8Array.fromHex("6" + T("1") + "62").toHex(), "6162", "0-2 location.hash", "one digit of a byte");
  check(Uint8Array.fromHex(T("616") + T("2", "window.name") + "63").toHex(), "616263", "0-4 location.hash",
        "a byte of two inputs has the first one");
  check(Uint8Array.fromHex(T("61") + T("62", "window.name")).toHex(), "6162", "0-2 location.hash,2-4 window.name",
        "two inputs");
  check(Uint8Array.fromHex("6162").toHex(), "6162", "", "no input");
  check(Uint8Array.fromHex("").toHex(), "", "", "nothing");
  const long = "61".repeat(5000);
  check(Uint8Array.fromHex(long + T("62") + long).toHex(), `${long}62${long}`, "10000-10002 location.hash", "a long text");
}

function testBase64() {
  // Each sign that holds a bit of an input is marked, as in btoa().
  check(decoded().toBase64(), BASE64, "4-7 location.hash", "toBase64()");
  check(decoded().toBase64({omitPadding: true}), "b3dub25lZQ", "4-7 location.hash", "without padding");
  check(decoded().subarray(3, 4).toBase64({omitPadding: true}), "bw", "0-2 location.hash", "a single byte");
  const signs = T("fbff");
  check(Uint8Array.fromHex(signs).toBase64({alphabet: "base64url"}), "-_8=", "0-3 location.hash", "the other alphabet");

  for (const [what, text, wanted] of [
    ["whole groups", `b3du${T("b25l")}ZQ==`, "6-12 location.hash"],
    ["white space before and within", ` b3\ndu\t${T("b2 5l")}ZQ==`, "6-12 location.hash"],
    ["a mark on white space alone", `b3du${T(" \n")}b25lZQ==`, ""],
    ["up to the padding", `b3dub25l${T("ZQ==")}`, "12-14 location.hash"],
    ["without padding", `b3dub25l${T("ZQ")}`, "12-14 location.hash"],
  ]) {
    check(Uint8Array.fromBase64(text).toHex(), HEX, wanted, what);
  }
  check(Uint8Array.fromBase64(T("-_8="), {alphabet: "base64url"}).toHex(), "fbff", "0-4 location.hash", "the other alphabet");
  check(Uint8Array.fromBase64(BASE64).toHex(), HEX, "", "no input");
}

function testInto() {
  const array = new Uint8Array(10);
  let {read, written} = array.setFromHex(HEX);
  assertEq(`${read} ${written}`, "14 7", "setFromHex()");
  check(array.toHex(), `${HEX}000000`, "6-10 location.hash", "setFromHex()");
  array.subarray(3).setFromHex("6f6e");
  check(array.toHex(), `${HEX}000000`, "", "equal bytes of the page");

  ({read, written} = array.subarray(2).setFromBase64(`b3du${T("b25l")}ZQ==`));
  assertEq(`${read} ${written}`, "12 7", "setFromBase64()");
  check(array.toHex(), "6f776f776e6f6e656500", "10-16 location.hash", "setFromBase64() behind the start");

  // Only what has room is read.
  const short = new Uint8Array(4);
  ({read, written} = short.setFromBase64(`b3du${T("b25l")}`));
  assertEq(`${read} ${written}`, "4 3", "the first group fits");
  check(short.toHex(), "6f776e00", "", "an input that has no room");
  ({written} = short.setFromHex(HEX));
  assertEq(written, 4, "four bytes fit");
  check(short.toHex(), "6f776e6f", "6-8 location.hash", "a part of an input");

  for (const write of [() => array.setFromHex(T("616")), () => array.setFromHex(T("6x")), () => array.setFromBase64(T("b*du"))]) {
    let error;
    try {
      write();
    } catch (e) {
      error = e;
    }
    assertEq(error instanceof SyntaxError, true, "a text that is none");
  }
}

// One for each call, as for btoa() and atob().
function testSteps() {
  assertEq(steps(decoded().toHex()), "Uint8Array.toHex,Uint8Array.fromHex", "hex");
  assertEq(steps(Uint8Array.fromBase64(T("b25l")).toBase64()), "Uint8Array.toBase64,Uint8Array.fromBase64", "base64");
  const array = new Uint8Array(4);
  array.setFromHex(T("6f6e"));
  assertEq(steps(array.toHex()), "Uint8Array.toHex,Uint8Array.setFromHex", "setFromHex()");
  array.setFromBase64(T("b25l"));
  assertEq(steps(array.toHex()), "Uint8Array.toHex,Uint8Array.setFromBase64", "setFromBase64()");
  const text = T("6f6e");
  Uint8Array.fromHex(text);
  assertEq(steps(text), "", "the text itself gets none");
}

function testShared() {
  if (typeof SharedArrayBuffer !== "function") {
    return;
  }
  const array = new Uint8Array(new SharedArrayBuffer(4));
  array.setFromHex(T("6f6e"));
  check(array.toHex(), "6f6e0000", "", "shared memory has no marks");
}

if (Uint8Array.fromHex) {
  runTaintTest(testHex);
  runTaintTest(testBase64);
  runTaintTest(testInto);
  runTaintTest(testSteps);
  runTaintTest(testShared);
}

if (typeof reportCompare === "function") {
  reportCompare(true, true);
}
