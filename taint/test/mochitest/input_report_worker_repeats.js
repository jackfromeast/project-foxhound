// Compares one input by the calls of six functions, each in a task of its own.
const text = new URLSearchParams(location.search).get("fxname");
const isGood = value => value === "fxgood";
const askers = Array.from({length: 6}, (_, i) =>
  new Function("isGood", `return function ask${i}(value) { isGood(value); }`)(isGood));
(async () => {
  for (const ask of askers) {
    ask(text);
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  postMessage("done");
})();
