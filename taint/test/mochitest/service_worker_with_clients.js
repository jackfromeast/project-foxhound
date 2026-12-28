// Opens and navigates windows with an address that has an input.

const reports = [];
addEventListener("__taintreport", ({detail: {sink, str}}) => reports.push(`${sink} ${str}`));

// No window opens with this address, but the call is taken.
const open = () => clients.openWindow(`http://a b/${String.tainted("fxsink", "location.search")}`);

const CALLS = {
  open,
  async navigate(address) {
    const [client] = await clients.matchAll();
    return client.navigate(address);
  },
};

async function call(name, ...args) {
  reports.length = 0;
  const isRefused = await CALLS[name](...args).then(() => false, () => true);
  return {told: reports.splice(0), isRefused};
}

let answerToClick;
addEventListener("message", (event) => {
  const {data: [name, ...args], ports: [port]} = event;
  if (name === "click") {
    answerToClick = port;
  } else {
    event.waitUntil(call(name, ...args).then((answer) => port.postMessage(answer)));
  }
});
addEventListener("notificationclick", (event) => {
  event.waitUntil(call("open").then((answer) => answerToClick.postMessage(answer)));
});
