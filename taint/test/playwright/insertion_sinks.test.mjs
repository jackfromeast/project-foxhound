// Checks through Playwright that markup parsed into template content and then
// inserted by script reports a sink with the location.search source, both for
// the DOM APIs directly and for lit-html's unsafeHTML directive.
//
// Usage:
//   npm install
//   FOXHOUND_BINARY=/path/to/foxhound node insertion_sinks.test.mjs [runs=1]
import {firefox} from 'playwright-core';
import {existsSync, readFileSync} from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PAYLOAD = '<img src=x onerror="executed.push(this.parentNode.dataset.case)">';
const PAGES = ['insertion_sinks.html', 'insertion_sinks_lit.html'];
const SOURCE = 'location.search';

function serve() {
  const server = http.createServer((req, res) => {
    const {pathname} = new URL(req.url, 'http://localhost');
    const file = pathname.startsWith('/lit-html/') ?
        path.join(HERE, 'node_modules', pathname) :
        path.join(HERE, pathname);
    if (!file.startsWith(HERE) || !existsSync(file)) {
      res.statusCode = 404;
      res.end();
      return;
    }
    res.setHeader('content-type', file.endsWith('.js') ? 'text/javascript' : 'text/html; charset=utf-8');
    res.end(readFileSync(file));
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

async function casesOf(url) {
  const browser = await firefox.launch({
    headless: true,
    executablePath: process.env.FOXHOUND_BINARY,
    firefoxUserPrefs: {'tainting.active': true},
  });
  try {
    const page = await (await browser.newContext()).newPage();
    await page.goto(url);
    await page.waitForFunction(() => window.done === true, null, {timeout: 20000});
    return await page.evaluate(() => window.cases);
  } finally {
    await browser.close();
  }
}

if (!process.env.FOXHOUND_BINARY) {
  console.error('Set FOXHOUND_BINARY to the Foxhound executable.');
  process.exit(2);
}
const runs = Number(process.argv[2] ?? 1);
const server = await serve();
const base = `http://127.0.0.1:${server.address().port}/`;
let failures = 0;
for (let run = 1; run <= runs; run++) {
  for (const page of PAGES) {
    for (const c of await casesOf(`${base}${page}?q=${encodeURIComponent(PAYLOAD)}`)) {
      // Exactly the expected reports, each from location.search. lit-html's
      // first insertBefore goes into a template instance that is not
      // connected yet, so it does not report.
      const expected = c.expected.map((sink) => `${sink} <- ${SOURCE}`);
      const ok = JSON.stringify(c.reports) === JSON.stringify(expected);
      failures += ok ? 0 : 1;
      console.log(`run ${run} ${ok ? 'PASS' : 'FAIL'} | ${c.name} | expected ${JSON.stringify(expected)}, ` +
          `got ${JSON.stringify(c.reports)} | payload ran: ${c.executed}`);
    }
  }
}
server.close();
console.log(failures ? `${failures} failing checks` : 'all checks passed');
process.exit(failures ? 1 : 0);
