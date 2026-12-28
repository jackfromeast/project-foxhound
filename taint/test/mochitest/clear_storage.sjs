// The storage of the site is gone when the answer has come.
function handleRequest(request, response) {
  response.setHeader("Clear-Site-Data", '"storage"');
  response.write("cleared");
}
