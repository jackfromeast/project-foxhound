"use strict";

// Answers with the document of the query, which stands there in base64, so that
// only the other parameters come back as they are.
function handleRequest(request, response) {
  const params = new URLSearchParams(request.queryString);
  response.setHeader("Content-Type", "text/html; charset=utf-8", false);
  response.setHeader("Cache-Control", "no-store", false);
  response.write(atob(params.get("document")));
}
