"use strict";

// Answers the path reflection mochitest. Its own file name is the path
// segment a test looks for: path:4 of /tests/taint/test/mochitest/<name>.
// Each mode writes that segment back as a value or as part of a URL.

const SEGMENT = "input_reflection_path_fx7k2m9q4w.sjs";
const PATH = `/tests/taint/test/mochitest/${SEGMENT}`;

const CAPTURE = `<script>
window.fxRecords = [];
addEventListener("__inputreport", e => {
  if (!e.isTrusted) {
    return;
  }
  for (const r of e.detail.records) {
    if (r.kind === "reflection") {
      window.fxRecords.push(r);
    }
  }
}, true);
</script>`;

function page(response, body, head = "") {
  response.setHeader("Content-Type", "text/html; charset=utf-8", false);
  response.setHeader("Cache-Control", "no-store", false);
  response.write(
    `<!doctype html><html><head>${CAPTURE}${head}</head><body>${body}<script>window.fxLoaded = true;</script></body></html>`
  );
}

const MODES = {
  // The segment as a value: in text, an attribute and an inline script.
  value(response) {
    page(
      response,
      `<p id="text">Results for ${SEGMENT}</p>` +
        `<div id="attr" data-controller="${SEGMENT}">x</div>` +
        `<script>window.dataLayer = [{controller: "${SEGMENT}"}];</script>`
    );
  },
  // The segment only as part of copies of the URL.
  echo(response) {
    const json = JSON.stringify({ url: `https://example.org${PATH}` }).replace(/\//g, "\\/");
    page(
      response,
      `<a id="link" href="${PATH}">self</a>` +
        `<a id="share" href="/share?u=${encodeURIComponent(`https://example.org${PATH}`)}">share</a>` +
        `<script>window.fxState = ${json}; var fxNext = "&#x2F;mochitest&#x2F;${SEGMENT}";</script>` +
        `<script>window.fxRouter = {routePath: "${PATH.replace(/\//g, "\\u002F")}"};</script>`,
      `<link rel="canonical" href="https://example.org${PATH}">`
    );
  },
  // A redirect whose Location copies the URL, to the value mode.
  hop(response) {
    response.setStatusLine("1.1", 302, "Found");
    response.setHeader("Location", `${PATH}?mode=value`, false);
    response.setHeader("Cache-Control", "no-store", false);
  },
};

function handleRequest(request, response) {
  const params = new URLSearchParams(request.queryString);
  const mode = MODES[params.get("mode")];
  if (!mode) {
    response.setStatusLine("1.1", 404, "Not Found");
    return;
  }
  mode(response);
}
