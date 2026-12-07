"use strict";

// Answers test_canary_fallback.html: the query parameter v as JSON.
function handleRequest(request, response) {
  const match = /(?:^|&)v=([^&]*)/.exec(request.queryString);
  const value = match ? decodeURIComponent(match[1]) : "";
  response.setHeader("Content-Type", "application/json", false);
  response.setHeader("Cache-Control", "no-store", false);
  response.write(JSON.stringify({ v: value }));
}
