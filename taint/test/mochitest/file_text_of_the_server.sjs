"use strict";

// A page whose texts come from the server, but for what its script writes while
// it is parsed. `?long` has a text that arrives in many pieces, `?xhtml` goes
// through the parser of XML, `?unclosed` ends within a script.
function handleRequest(request, response) {
  const query = request.queryString;
  if (query === "long") {
    response.setHeader("Content-Type", "text/html", false);
    response.write(`<!DOCTYPE html><title>long</title><p id="long">${"0123456789".repeat(100000)}</p>`);
    return;
  }
  if (query === "unclosed") {
    response.setHeader("Content-Type", "text/html", false);
    response.write(`<!DOCTYPE html><title>own</title><script id="unclosed">own`);
    return;
  }
  if (query === "xhtml") {
    response.setHeader("Content-Type", "application/xhtml+xml", false);
    response.write(`<html xmlns="http://www.w3.org/1999/xhtml"><head><title>own</title></head><body>
      <p id="text">own</p><p id="comment"><!--own--></p><p id="cdata"><![CDATA[own]]></p>
      <p id="long">${"0123456789".repeat(1000)}</p></body></html>`);
    return;
  }
  response.setHeader("Content-Type", "text/html", false);
  response.write(`<!--own--><!DOCTYPE html><html><head><title> own  title </title></head><body>
<p id="text">own</p>
<p id="nested"><b>own</b> <i class="a">text</i></p>
<p id="comment"><!--own--></p>
<p id="written">own<script>document.write("written")</script></p>
<p id="behind">own</p>
<script id="template" type="text/template">own</script>
<template id="markup"><i>own</i></template>
<textarea id="area">own</textarea>
<output id="output">own</output>
<form><select id="select" name="own"><option> own </option></select></form>
<a id="link" href="#">own</a>
<div id="host"><template shadowrootmode="open" shadowrootserializable>own</template>own</div>
<div id="table"><table>own</table></div>
<p id="open">own<script>document.write("<i>")</script>own</p>
<p id="last">own</p>
</body></html>`);
}
