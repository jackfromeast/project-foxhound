// Reads self.location, for test_input_report_worker_location.html.
const search = self.location.search;
postMessage({
  search,
  href: String(self.location),
  hash: self.location.hash,
  searchTaint: search.taint.length,
});
