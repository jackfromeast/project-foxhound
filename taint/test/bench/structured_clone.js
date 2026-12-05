// Times structured clone in the JS shell: serialize and deserialize of objects
// with untainted and tainted strings. Prints the median, minimum and maximum
// time of each case over the rounds, in milliseconds.
//
// Usage, from the root of the tree, see README.md:
//   obj-tf-release/dist/bin/js taint/test/bench/structured_clone.js [rounds=15]

const ROUNDS = Number(scriptArgs[0] ?? 15);
const STRINGS = 1000;

// An object holding STRINGS strings of 40 characters, tainted or not. Each
// tainted string comes from its own String.tainted call, so its flow has a node
// of its own.
function objectOf(tainted) {
  const object = {};
  for (let i = 0; i < STRINGS; i++) {
    const s = `value number ${i} `.padEnd(40, "x");
    object["k" + i] = tainted ? String.tainted(s) : s;
  }
  return object;
}

function shortWords() {
  const words = [];
  for (let i = 0; i < 10000; i++) {
    words.push("w" + i);
  }
  return words;
}

function roundTrips(value, count, scope) {
  for (let i = 0; i < count; i++) {
    deserialize(serialize(value, [], {scope}), {scope});
  }
}

function bench(name, value, count, scope) {
  roundTrips(value, 20, scope);
  const times = [];
  for (let round = 0; round < ROUNDS; round++) {
    const start = performance.now();
    roundTrips(value, count, scope);
    times.push(performance.now() - start);
  }
  times.sort((a, b) => a - b);
  const median = times[Math.floor(times.length / 2)];
  print(`${name}\t${scope}\tmedian ${median.toFixed(2)}\tmin ${times[0].toFixed(2)}\t` +
        `max ${times[times.length - 1].toFixed(2)}`);
}

const untainted = objectOf(false);
bench("1000 untainted strings, 100 round trips", untainted, 100, "SameProcess");
bench("1000 untainted strings, 100 round trips", untainted, 100, "DifferentProcess");
bench("10,000 short untainted strings in an array, 20 round trips", shortWords(), 20, "DifferentProcess");
const tainted = objectOf(true);
bench("1000 tainted strings, 100 round trips", tainted, 100, "SameProcess");
bench("1000 tainted strings, 100 round trips", tainted, 100, "DifferentProcess");
const parsed = JSON.parse(String.tainted(JSON.stringify(objectOf(false))));
bench("1000 strings from one JSON.parse of a tainted text, 100 round trips", parsed, 100, "DifferentProcess");
