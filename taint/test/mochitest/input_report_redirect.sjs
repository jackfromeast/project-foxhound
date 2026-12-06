// Answers with a 302 to frame.html, for the input report navigation tests.
function handleRequest(request, response) {
  response.setStatusLine(request.httpVersion, 302, "Found");
  response.setHeader("Location", "frame.html?redirected=1", false);
  response.setHeader("Cache-Control", "no-store", false);
}
