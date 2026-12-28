// A page that transforms itself by a sheet that loads many files meanwhile.
const LOADS = 200;

function handleRequest(request, response) {
  response.setHeader("Content-Type", "text/xml");
  const part = request.queryString.split("&")[0];
  if (part === "data") {
    response.write("<data>x</data>");
  } else if (part === "sheet") {
    const loads = Array.from({length: LOADS}, (_, i) =>
      `<xsl:value-of select="document('xslt_that_loads.sjs?data&amp;${i}')/data"/>`);
    response.write(`<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
      <xsl:output method="html"/>
      <xsl:template match="/"><html><body><p id="loaded">${loads.join("")}</p></body></html></xsl:template>
    </xsl:stylesheet>`);
  } else {
    response.write('<?xml-stylesheet type="text/xsl" href="xslt_that_loads.sjs?sheet"?><page/>');
  }
}
