"use strict";

// Answers with the query parameter v twice. The second one is cut: its end comes
// half a second after its start.
// With "length" it answers with a text of that length at once, which has the
// value at each place of the list "at".
let timer;
function handleRequest(request, response) {
  const value = decodeURIComponent(/(?:^|&)v=([^&]*)/.exec(request.queryString)[1]);
  const long = /&length=(\d+)&at=([\d,]+)/.exec(request.queryString);
  if (long) {
    // Each part between two values has a letter of its own. Else a piece can be
    // equal to a part of an earlier one, and a decoder then takes over its taint.
    let text = "";
    for (const [i, place] of long[2].split(",").entries()) {
      text = text.padEnd(Number(place), "abcdef"[i]) + value;
    }
    response.setHeader("Content-Type", "text/plain", false);
    response.setHeader("Cache-Control", "no-store", false);
    response.write(text.padEnd(Number(long[1]), "x"));
    return;
  }
  response.processAsync();
  response.setHeader("Content-Type", "text/plain", false);
  response.setHeader("Cache-Control", "no-store", false);
  response.write(`own ${value} own ${value.slice(0, 5)}`);
  timer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
  timer.initWithCallback(() => {
    response.write(`${value.slice(5)} end`);
    response.finish();
  }, 500, Ci.nsITimer.TYPE_ONE_SHOT);
}
