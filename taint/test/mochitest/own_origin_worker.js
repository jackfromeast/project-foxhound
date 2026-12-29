// Reads self.location.href, for test_location_own_host.html.
const address = self.location.href;
const ranges = Array.from(address.taint, ({begin, end, flow}) =>
  `${begin}-${end} ${Array.from(flow).filter(step => step.source).map(step => step.operation).reverse().join("+")}`);
postMessage([address, ranges.join()].join("|"));
