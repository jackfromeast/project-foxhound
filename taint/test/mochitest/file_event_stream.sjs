function handleRequest(request, response) {
  response.setHeader("Content-Type", "text/event-stream", false);
  for (let i = 0; i < 50; i++) {
    response.write(`data: a text of the page number ${i}\n\n`);
  }
}
