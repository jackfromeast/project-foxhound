"use strict";

// Answers the Wave 4 reflection mochitests. Each mode writes named query
// parameters back into one place of the response. Every HTML page starts
// with a script that collects the frame's reflection records.

const CAPTURE = `<script>
window.fxRecords = [];
window.fxAll = [];
window.fxDropped = {};
window.fxSinks = [];
addEventListener("__inputreport", e => {
  if (!e.isTrusted) {
    return;
  }
  Object.assign(window.fxDropped, e.detail.dropped);
  for (const r of e.detail.records) {
    window.fxAll.push(r);
    if (r.kind === "reflection") {
      window.fxRecords.push(r);
    }
  }
}, true);
addEventListener("__taintreport", e => {
  const ops = [];
  for (const range of e.detail.str.taint || []) {
    for (const op of range.flow) {
      ops.push(op.operation);
    }
  }
  window.fxSinks.push({sink: e.detail.sink, ops});
}, true);
</script>`;

function parseQuery(query) {
  const params = {};
  for (const pair of query.split("&")) {
    if (!pair) {
      continue;
    }
    const eq = pair.indexOf("=");
    const key = decodeURIComponent((eq < 0 ? pair : pair.slice(0, eq)).replace(/\+/g, " "));
    const value = eq < 0 ? "" : decodeURIComponent(pair.slice(eq + 1).replace(/\+/g, " "));
    params[key] = value;
  }
  return params;
}

function escapeHtml(text) {
  return text.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
}

function entities(text) {
  return [...text].map(c => `&#${c.codePointAt(0)};`).join("");
}

function scriptJson(value) {
  return JSON.stringify(value).replace(/</g, "\\u003c");
}

// response.write() sends one byte per UTF-16 unit, so non-ASCII text is
// encoded to UTF-8 bytes first.
function utf8(text) {
  return String.fromCharCode(...new TextEncoder().encode(text));
}

function send(response, type, body, headers = {}) {
  response.setHeader("Content-Type", type, false);
  response.setHeader("Cache-Control", "no-store", false);
  for (const [name, value] of Object.entries(headers)) {
    response.setHeader(name, value, false);
  }
  response.write(utf8(body));
}

function page(response, body, headers = {}, head = "") {
  send(
    response,
    "text/html; charset=utf-8",
    `<!doctype html><html><head>${CAPTURE}${head}</head><body>${body}<script>window.fxLoaded = true;</script></body></html>`,
    headers
  );
}

function redirect(response, status, location) {
  response.setStatusLine("1.1", status, "Redirect");
  response.setHeader("Location", location, false);
  response.setHeader("Cache-Control", "no-store", false);
}

const MODES = {
  text(p, response) {
    page(
      response,
      `<p>Results for ${escapeHtml(p.q || "")}</p><p>${entities(p.h || "")}</p><textarea>${escapeHtml(p.t || "")}</textarea>`,
      {},
      `<title>${escapeHtml(p.ti || "")}</title>`
    );
  },
  many({ mode, ...values }, response) {
    const items = Object.entries(values).map(([key, value]) => `<li id="${escapeHtml(key)}">${escapeHtml(value)}</li>`);
    page(response, `<ul>${items.join("")}</ul>`);
  },
  long(p, response) {
    const line = `<p>${"a text of the page. ".repeat(3200)}</p>`;
    response.setHeader("Content-Type", "text/html; charset=utf-8", false);
    response.setHeader("Cache-Control", "no-store", false);
    // The text is too long for send(), which encodes it.
    response.write(
      `<!doctype html><html><head>${CAPTURE}</head><body>${line.repeat(140)}<p>${escapeHtml(p.q)}</p><script>window.fxLoaded = true;</script></body></html>`
    );
  },
  attributes(p, response) {
    const ids = p.i
      ? `<div id="panel-${escapeHtml(p.i)}" class="tab tab-${escapeHtml(p.i)} active">x</div>`
      : "";
    const style = p.i ? "<style>.active { color: rgb(1, 2, 3); }</style>" : "";
    page(
      response,
      ids +
      `<a href="/x?next=${encodeURIComponent(p.a || "")}">x</a>` +
        `<input value="${escapeHtml(p.v || "")}">` +
        `<svg><a href="/x?s=${encodeURIComponent(p.s || "")}"></a></svg>` +
        `<a href="/x?u=${[...(p.u || "")].map(c => "%" + c.charCodeAt(0).toString(16)).join("")}">u</a>`,
      {},
      `<meta http-equiv="Refresh" content="300; url=/x?to=${encodeURIComponent(p.r || "")}">${style}`
    );
  },
  scripts(p, response) {
    const island = p.e ? { q: p.j || "", e: p.e } : { q: p.j || "" };
    page(
      response,
      `<script id="fxs">var fxS = ${scriptJson(p.s || "")}; var fxO = {s: ${scriptJson(p.s || "")}};` +
        (p.e ? ` var fxE = ${scriptJson(p.e)};` : "") +
        `</script>` +
        `<script type="application/json" id="island">${scriptJson(island)}</script>` +
        `<!-- ${(p.c || "").replace(/-/g, "")} -->` +
        `<style>/* ${(p.y || "").replace(/[<*/]/g, "")} */</style>` +
        (p.euro ? `<p id="euro">&#8364; ${escapeHtml(p.j || "")}</p>` : "")
    );
  },
  headers(p, response) {
    const headers = {};
    if (p.c) {
      headers["Set-Cookie"] = `fxc=${encodeURIComponent(p.c)}; Path=/`;
    }
    if (p.r) {
      headers.Refresh = `300; url=/x?to=${encodeURIComponent(p.r)}`;
    }
    page(response, "<p>Headers.</p>", headers);
  },
  redirect(p, response) {
    redirect(response, 302, `input_reflection.sjs?mode=landing&ref=${encodeURIComponent(p.to || "")}`);
  },
  landing(p, response) {
    page(response, "<p>Landing.</p>");
  },
  cached(p, response) {
    const counter = `fxCachedHits:${p.q || ""}`;
    setSharedState(counter, String(Number(getSharedState(counter) || "0") + 1));
    response.setHeader("Content-Type", "text/html; charset=utf-8", false);
    response.setHeader("Cache-Control", "max-age=3600", false);
    response.write(
      `<!doctype html><html><head>${CAPTURE}</head><body><p>Cached ${escapeHtml(p.q || "")}</p><script>window.fxLoaded = true;</script></body></html>`
    );
  },
  hits(p, response) {
    send(response, "text/plain", getSharedState(`fxCachedHits:${p.q || ""}`) || "0");
  },
  hop(p, response) {
    redirect(
      response,
      301,
      `input_reflection.sjs?mode=hop2&a=${encodeURIComponent(p.a || "")}&b=${encodeURIComponent(p.b || "")}`
    );
  },
  hop2(p, response) {
    redirect(response, 307, `input_reflection.sjs?mode=landing&ref=${encodeURIComponent(p.b || "")}`);
  },
  slowtext(p, response) {
    const q = p.q || "";
    response.processAsync();
    send(response, "text/plain", `head ${q.slice(0, 5)}`);
    const timer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
    timer.initWithCallback(
      () => {
        response.write(`${q.slice(5)} tail`);
        response.finish();
      },
      300,
      Ci.nsITimer.TYPE_ONE_SHOT
    );
  },
  split(p, response) {
    const q = p.q || "";
    response.processAsync();
    send(
      response,
      "text/html; charset=utf-8",
      `<!doctype html><html><head>${CAPTURE}</head><body><p id="t">${q.slice(0, 5)}`
    );
    const timer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
    timer.initWithCallback(
      () => {
        response.write(`${q.slice(5)} tail</p><script>window.fxLoaded = true;</script></body></html>`);
        response.finish();
      },
      300,
      Ci.nsITimer.TYPE_ONE_SHOT
    );
  },
  docwrite(p, response) {
    const w = p.w || "";
    const i = p.i || "";
    page(
      response,
      `<script>document.write('<script src="input_reflection.sjs?mode=slowjs"><\\/script><p id="w">' + ${scriptJson(w.slice(0, 4))} + ${scriptJson(w.slice(4))} + '</p>');</script>` +
        `<div id="d"></div><script>document.getElementById("d").innerHTML = "<p>" + ${scriptJson(i.slice(0, 4))} + ${scriptJson(i.slice(4))} + "</p>";</script>` +
        `<p id="n">${escapeHtml(p.n || "")}</p>`
    );
  },
  slowjs(p, response) {
    response.processAsync();
    const timer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
    timer.initWithCallback(
      () => {
        send(response, "text/javascript", "window.fxSlow = true;");
        response.finish();
      },
      200,
      Ci.nsITimer.TYPE_ONE_SHOT
    );
  },
  jsonp(p, response) {
    const callback = /^[A-Za-z_$][\w$]*$/.test(p.callback || "") ? p.callback : "fxCallback";
    const data = p.e ? { q: p.q || "", e: p.e } : { q: p.q || "" };
    send(response, "text/javascript; charset=utf-8", `${callback}(${scriptJson(data)});`);
  },
  // Values out of the address in |next|, and |back|, which goes back as it is.
  address(p, response) {
    const queryOf = address => parseQuery((address || "").replace(/^[^?]*\?/, "").replace(/#.*$/, ""));
    const inner = queryOf(p.next);
    page(
      response,
      `<p id="q">${escapeHtml(inner.q || "")}</p><p id="last">${escapeHtml(p.last || "")}</p>` +
        `<p id="deep">${escapeHtml(queryOf(inner.to).q || "")}</p>` +
        `<p id="words">1 true en enabled</p><a href="${escapeHtml(p.back || "")}">back</a>`
    );
  },
  // As a script of an advertiser does, which gets the address of the page.
  addressscript(p, response) {
    send(response, "text/javascript; charset=utf-8", `var fxUrl = "${encodeURIComponent(p.url)}";`);
  },
  addresspage(p, response) {
    const own = `https://page.example/?q=${p.q}&pad=${"x-".repeat(300)}&other=fxotherval2`;
    page(response, `<script src="input_reflection.sjs?mode=addressscript&url=${encodeURIComponent(own)}"></script>`);
  },
  jsonppage(p, response) {
    const callback = p.cb || "fxCallback";
    page(
      response,
      `<script>window[${scriptJson(callback)}] = data => { window.fxData = data; window.fxDone = true; };</script>` +
        `<script src="input_reflection.sjs?mode=jsonp&callback=${encodeURIComponent(callback)}&q=${encodeURIComponent(p.q || "")}&e=${encodeURIComponent(p.e || "")}"></script>`
    );
  },
  // Raw text of a template behind characters that have several bytes in UTF-8,
  // more units than one in UTF-16, or that are joined.
  rawscript(p, response) {
    send(response, "text/javascript; charset=utf-8", `var fxRaw = String.raw\`\u{1F600}\u20ac\r\n${p.q}\\n\`;`);
  },
  rawpage(p, response) {
    page(response, `<script src="input_reflection.sjs?mode=rawscript&q=${encodeURIComponent(p.q)}"></script>`);
  },
  custom(p, response) {
    page(
      response,
      `<x-ref id="ce" onclick="${escapeHtml(`fxGo(${scriptJson(p.o || "")})`)}"></x-ref>`,
      {},
      `<script>customElements.define("x-ref", class extends HTMLElement {});</script>`
    );
  },
  splitscript(p, response) {
    response.processAsync();
    send(
      response,
      "text/html; charset=utf-8",
      `<!doctype html><html><head>${CAPTURE}</head><body><script id="fxs2">var fxS2 = ${scriptJson(p.s || "")};\n`
    );
    const timer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
    timer.initWithCallback(
      () => {
        response.write(`var fxT2 = 1;\n</script><script>window.fxLoaded = true;</script></body></html>`);
        response.finish();
      },
      Number(p.delay || 300),
      Ci.nsITimer.TYPE_ONE_SHOT
    );
  },
  e2epage(p, response) {
    page(response, `<script src="input_reflection.sjs?mode=e2escript&chunks=${p.chunks || 2}"></script>`);
  },
  e2escript(p, response) {
    const first = `var fxA = "e2eplain01";\n`;
    const second = `var fxB = "e2etaint01";\n`;
    const begin = first.length + second.indexOf("e2etaint01");
    const headers = { "X-Taint": `[{"begin": ${begin}, "end": ${begin + 10}, "source": "e2e"}]` };
    if (p.chunks === "1") {
      send(response, "text/javascript", first + second, headers);
      return;
    }
    response.processAsync();
    send(response, "text/javascript", first, headers);
    const timer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
    timer.initWithCallback(
      () => {
        response.write(second);
        response.finish();
      },
      300,
      Ci.nsITimer.TYPE_ONE_SHOT
    );
  },
  api(p, response) {
    send(response, "application/json; charset=utf-8", JSON.stringify({ q: p.q || "", items: [] }));
  },
  apiredirect(p, response) {
    redirect(response, 302, `input_reflection.sjs?mode=api&q=${encodeURIComponent(p.to || "")}`);
  },
  apicors(p, response) {
    send(response, "application/json; charset=utf-8", JSON.stringify({ q: p.q || "" }), {
      "Access-Control-Allow-Origin": "http://mochi.test:8888",
    });
  },
  crossapiredirect(p, response) {
    redirect(
      response,
      302,
      `http://example.org/tests/taint/test/mochitest/input_reflection.sjs?mode=apicors&q=${encodeURIComponent(p.to || "")}`
    );
  },
  apicookie(p, response) {
    send(response, "application/json", "{}", {
      "Set-Cookie": `fxapi=${encodeURIComponent(p.c || "")}; Path=/`,
      "Access-Control-Allow-Origin": "http://mochi.test:8888",
    });
  },
  store(p, response) {
    if (p.note) {
      setSharedState("fxNote", p.note);
    }
    page(response, "<p>Saved.</p>");
  },
  show(p, response) {
    page(response, `<p id="note">Your note: ${escapeHtml(getSharedState("fxNote"))}</p>`);
  },
};

function handleRequest(request, response) {
  const p = parseQuery(request.queryString);
  (MODES[p.mode] || MODES.landing)(p, response);
}
