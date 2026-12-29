// |reftest| skip-if(!this.hasOwnProperty("Intl"))
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Intl.ListFormat writes the texts of a list into one. Each keeps its taint,
// and the words between them have none.

const marked = text => text.taint.map(({begin, end, flow}) =>
  `${text.slice(begin, end)}: ${flow.at(-1).operation}`).join(", ");

const query = String.tainted("a, \u00e9", "location.search");
const hash = String.tainted("b", "location.hash");
const part = "own " + query;

function formattedLists() {
  const {format, formatToParts} = Intl.ListFormat.prototype;
  const list = new Intl.ListFormat("en");
  const both = "a, \u00e9: location.search, b: location.hash";
  for (const [texts, wanted, taint] of [
    [[query, "own"], "a, \u00e9 and own", "a, \u00e9: location.search"],
    [["own", hash], "own and b", "b: location.hash"],
    [["own", part, "", hash], "own, own a, \u00e9, , and b", both],
    [["", "", query, "", "", "own", "", hash], ", , a, \u00e9, , , own, , and b",
     both],
    [["", hash, ""], ", b, and ", "b: location.hash"],
    [["", "", "own"], ", , and own", ""],
    [["own", "text"], "own and text", ""],
    [[hash], "b", "b: location.hash"],
    [["b"], "b", ""],
    [[], "", ""],
  ]) {
    const text = format.call(list, texts);
    assertEq(text, wanted);
    assertEq(marked(text), taint, `format, ${wanted}`);

    const parts = formatToParts.call(list, texts);
    assertEq(parts.map(({value}) => value).join(""), wanted);
    assertEq(parts.map(({value}) => marked(value)).filter(Boolean).join(", "),
             taint, `formatToParts, ${wanted}`);
    for (const {type, value} of parts) {
      if (type === "literal") {
        assertEq(value.taint.length, 0, "a word of the language");
      }
    }
  }
}

// The elements stand in the order of the list, also from right to left and
// without spaces.
function otherLanguages() {
  for (const locale of ["ar", "he", "ja", "th", "de", "fi", "zh-Hant"]) {
    for (const type of ["conjunction", "disjunction", "unit"]) {
      const text = new Intl.ListFormat(locale, {type})
        .format([hash, "own", query, "text", hash]);
      assertEq(marked(text), "b: location.hash, a, \u00e9: location.search, " +
               "b: location.hash", `${locale}, ${type}`);
    }
  }
}

formattedLists();
otherLanguages();

if (typeof reportCompare === "function")
  reportCompare(true, true);
