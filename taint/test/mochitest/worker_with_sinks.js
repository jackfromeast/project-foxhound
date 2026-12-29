// Writes an input into each sink that a worker can have. The page runs this as
// well, so that both can be compared.

const input = (text = "fxsink") => String.tainted(text, "location.search");
const ADDRESS = "fxpath";
const SERVER = "ws://mochi.test:8888/tests/taint/test/mochitest/file_websocket";

function opened() {
  const request = new XMLHttpRequest();
  request.open("POST", ADDRESS);
  return request;
}

// The server can still be starting.
async function connected() {
  for (;;) {
    const socket = new WebSocket(SERVER);
    if (await new Promise((resolve) => {
      socket.onopen = () => resolve(true);
      socket.onerror = () => resolve(false);
    })) {
      return socket;
    }
  }
}

const bytes = (text) => new TextEncoder().encode(input(text));

function form() {
  const body = new FormData();
  body.append(input("fxname"), input("fxvalue"));
  return body;
}

/* eslint-disable no-eval, no-implied-eval, no-new-func */
const WRITES = {
  eval: () => { eval(`/*${input()}*/`); },
  Function: () => { Function(`/*${input()}*/`); },
  setTimeout: () => clearTimeout(setTimeout(`/*${input()}*/`)),
  setInterval: () => clearInterval(setInterval(`/*${input()}*/`)),
  import: () => import(`data:text/javascript,/*${input()}*/`).catch(() => {}),
  importScripts: () => importScripts(`data:text/javascript,/*${input()}*/`),
  Worker: () => new Worker(`data:text/javascript,/*${input()}*/`).terminate(),
  fetch: () => {
    fetch(`${ADDRESS}?${input()}`, {method: "POST", body: input("fxbody"), headers: {"X-Own": input("fxvalue")}}).catch(() => {});
  },
  fetchBuffer: () => { fetch(ADDRESS, {method: "POST", body: bytes().buffer}).catch(() => {}); },
  fetchView: () => { fetch(ADDRESS, {method: "POST", body: bytes("fxsink, own").subarray(0, 6)}).catch(() => {}); },
  fetchForm: () => { fetch(ADDRESS, {method: "POST", body: form()}).catch(() => {}); },
  open: () => new XMLHttpRequest().open("GET", `${ADDRESS}?${input()}`),
  openWithName: () => new XMLHttpRequest().open("GET", ADDRESS, true, input("fxuser"), input("fxpassword")),
  setRequestHeader: () => opened().setRequestHeader(input("X-fxname"), input(" fxvalue ")),
  send: () => opened().send(input()),
  sendBuffer: () => opened().send(bytes().buffer),
  sendView: () => opened().send(bytes("fxsink, own").subarray(0, 6)),
  sendForm: () => opened().send(form()),
  sendParameters: () => opened().send(new URLSearchParams({a: input()})),
  sendNothing: () => opened().send(),
  WebSocket: () => new WebSocket(`${SERVER}?${input()}`).close(),
  webSocketSend: async () => {
    const socket = await connected();
    socket.send(input());
    socket.close();
  },
  webSocketSendBytes: async () => {
    const socket = await connected();
    socket.send(bytes().buffer);
    socket.send(bytes("fxview"));
    socket.close();
  },
  EventSource: () => new EventSource(`${ADDRESS}?${input()}`).close(),
  BroadcastChannel: () => {
    const channel = new BroadcastChannel("fxchannel");
    channel.postMessage({a: input()});
    channel.postMessage({deep: [bytes()]});
    channel.close();
  },
  MessagePort: () => new MessageChannel().port1.postMessage({a: input()}),
  MessagePortBytes: () => {
    const moved = bytes().buffer;
    new MessageChannel().port1.postMessage({deep: [moved]}, [moved]);
  },
  Blob: () => { new Blob([input()]); },
  // The address of the page or the worker.
  openOwn: () => new XMLHttpRequest().open("GET", ""),
  openPlain: () => new XMLHttpRequest().open("GET", ADDRESS),
  manyTimers: () => {
    for (let i = 0; i < 700; i++) {
      WRITES.setTimeout();
    }
  },
  // Calls that are refused have written nothing.
  badMethod: () => new XMLHttpRequest().open("TRACE", input()),
  badAddress: () => new XMLHttpRequest().open("GET", `http://a b/${input()}`),
  badHeader: () => opened().setRequestHeader(input("a b"), input()),
  headerTooEarly: () => new XMLHttpRequest().setRequestHeader("X-Own", input()),
  sendTooEarly: () => new XMLHttpRequest().send(input()),
};
/* eslint-enable no-eval, no-implied-eval, no-new-func */

// Writes that a listener of their report comes in between. Each tells how the
// call ended.
const ACTS = {
  open: (request) => request.open("POST", `${ADDRESS}?again`),
  setRequestHeader: (request) => request.setRequestHeader("X-Again", "1"),
  send: (request) => request.send("own"),
  abort: (request) => request.abort(),
};
const CALLS = {
  open: (request) => request.open("POST", `${ADDRESS}?${input()}`),
  setRequestHeader: (request) => request.setRequestHeader("X-Own", input()),
  send: (request) => request.send(input()),
  sendBuffer: (request) => request.send(bytes().buffer),
  sendView: (request) => request.send(bytes()),
};

async function runListeners() {
  const results = {};
  for (const [call, write] of Object.entries(CALLS)) {
    for (const [act, run] of Object.entries(ACTS)) {
      const request = opened();
      const lines = [];
      const attempt = (name, step) => {
        try {
          step(request);
          lines.push(name);
        } catch (error) {
          lines.push(`${name}: ${error.name}`);
        }
      };
      addEventListener("__taintreport", () => attempt(`${act} within`, run), {once: true});
      attempt(call, write);
      lines.push(`state ${request.readyState}`);
      request.abort();
      results[`${call}, ${act}`] = lines;
    }
  }
  return results;
}

// The sink with its argument, and the text. Without marks, since the answer of a
// worker is a sink as well.
const told = ({sink, str}) => {
  const {arguments: [argument]} = str.taint[0].flow.find(({operation}) => operation === sink);
  const text = `${sink}(${argument === "null" ? "" : argument}) ${str}`;
  return String.fromCharCode(...Array.from(text, (character) => character.charCodeAt()));
};

// What each write reports here, and "refused" for a call that throws. A window
// also hears of the flows of its workers, with their address.
async function runSinks(names) {
  const results = {};
  for (const name of names) {
    const lines = [];
    const hear = ({detail}) => typeof detail.worker === "string" || lines.push(told(detail));
    addEventListener("__taintreport", hear);
    try {
      await WRITES[name]();
    } catch {
      lines.push("refused");
    }
    removeEventListener("__taintreport", hear);
    results[name] = lines;
  }
  return results;
}

if (!globalThis.document) {
  const answer = async ({data, ports: [port]}) =>
    port.postMessage(await (data ? runSinks(data) : runListeners()));
  addEventListener("message", answer);
  addEventListener("connect", ({ports: [port]}) => { port.onmessage = answer; });
}
