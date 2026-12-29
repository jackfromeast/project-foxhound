"use strict";

// Writes parameters of the request into headers of the answer.
function handleRequest(request, response) {
  const params = new URLSearchParams(request.queryString);
  response.setHeader("Content-Type", "text/plain", false);
  response.setHeader("Cache-Control", params.has("cached") ? "max-age=600" : "no-store", false);
  response.setHeader("X-Plain", "a text of the server", false);
  response.setHeader("X-Echo", `before ${params.get("q")} after`, false);
  response.setHeader("X-Two", `${params.get("q")}, ${params.get("r")}`, false);
  if (params.has("name")) {
    response.setHeader(params.get("name"), "1", false);
  }
  if (params.has("cors")) {
    response.setHeader("Access-Control-Allow-Origin", "*", false);
    response.setHeader("Access-Control-Expose-Headers", "X-Echo", false);
  }
  response.write(params.get("body") ?? String(Math.random()));
}
