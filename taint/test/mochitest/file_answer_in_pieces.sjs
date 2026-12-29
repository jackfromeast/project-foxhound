// Answers with the bytes of ?bytes, in hex, one piece after the other where they
// have a comma. ?type is the type of the answer, ?taint its marks.

const {setTimeout} = ChromeUtils.importESModule("resource://gre/modules/Timer.sys.mjs");
const BinaryOutputStream = Components.Constructor(
  "@mozilla.org/binaryoutputstream;1", "nsIBinaryOutputStream", "setOutputStream");

function handleRequest(request, response) {
  const query = new URLSearchParams(request.queryString);
  response.setHeader("Content-Type", query.get("type"), false);
  response.setHeader("Cache-Control", "no-cache", false);
  if (query.has("taint")) {
    response.setHeader("X-Taint", query.get("taint"), false);
  }
  response.processAsync();
  const stream = new BinaryOutputStream(response.bodyOutputStream);
  const pieces = query.get("bytes").split(",");
  const next = () => {
    const bytes = (pieces.shift().match(/../g) ?? []).map((byte) => parseInt(byte, 16));
    stream.writeByteArray(bytes);
    if (pieces.length) {
      setTimeout(next, 50);
    } else {
      response.finish();
    }
  };
  next();
}
