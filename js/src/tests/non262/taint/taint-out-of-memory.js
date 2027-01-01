// |reftest| skip-if(!xulRuntime.shell||!('oomTest'in(this))) -- needs oomTest
// Reading the taint of a text when memory runs out throws, and ends nothing.

const text = String.tainted("a-b", "location.hash").replace(/-/g, "+").slice(1);

oomTest(() => text.taint);

reportCompare(0, 0);
