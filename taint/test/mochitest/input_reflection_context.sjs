"use strict";

// With "hex" it answers with the text that this stands for, which its address
// does not hold. With "page" it is a page that sends a value to the server,
// asks for a text with that value from its window, once more with keepalive, and
// from a worker, and tells in its title who found it there. With "isolated" too
// it is cross-origin isolated, and with "frame" it only tells what the page of
// that address found. Any other answer is empty.

const PAGE = `<!doctype html><script>
const ASK = async (url, keepalive = false) => {
  const text = await (await fetch(url, {keepalive})).text();
  return [...text.taint].some(({flow}) =>
    flow.some(({operation}) => operation === "server.reflection"));
};
onload = async () => {
  const here = location.origin + location.pathname;
  const value = "fxcontext" + Math.random().toString(36).slice(2, 10);
  await fetch(here + "?q=" + value);
  const hex = [...value].map(c => c.charCodeAt(0).toString(16)).join("");
  const url = here + "?hex=" + hex;
  const code = "const ASK = " + ASK + "; onmessage = async e => postMessage(await ASK(e.data));";
  const worker = new Worker(URL.createObjectURL(new Blob([code])));
  const answer = new Promise(resolve => { worker.onmessage = e => resolve(e.data); });
  worker.postMessage(url);
  document.title = "done, window " + await ASK(url) + ", keepalive " + await ASK(url, true) +
    ", worker " + await answer;
  parent.postMessage(document.title, "*");
};
</script>`;

const pageWith = frame => `<!doctype html><script>
onmessage = ({data}) => { document.title = data + (crossOriginIsolated ? ", isolated" : ""); };
</script><iframe src="${frame}"></iframe>`;

function handleRequest(request, response) {
  const params = new URLSearchParams(request.queryString);
  response.setHeader("Cache-Control", "no-store", false);
  response.setHeader("Content-Type", params.has("page") ? "text/html" : "text/plain", false);
  if (params.has("isolated")) {
    response.setHeader("Cross-Origin-Opener-Policy", "same-origin", false);
    response.setHeader("Cross-Origin-Embedder-Policy", "require-corp", false);
    response.setHeader("Cross-Origin-Resource-Policy", "cross-origin", false);
  }
  const hex = params.get("hex") ?? "";
  const page = params.has("frame") ? pageWith(params.get("frame")) : PAGE;
  response.write(params.has("page") ? page : `own ${hex.replace(/../g, two => String.fromCharCode(parseInt(two, 16)))}`);
}
