// Checks through Playwright that setting a tainted event handler attribute
// reports the eventHandler sink once with the attribute name, that an
// untainted handler reports nothing, and that a handler set in a DOMParser
// document is reported when its element is adopted into the page. Handlers
// that the parser creates from tainted SVG and MathML markup are reported by
// the markup sink only, and an SVG clone by the insertion that connects it.
// Each case must report exactly its expected sinks, and its handler must run
// when its event fires, unless the case expects it not to.
//
// Usage:
//   npm install
//   FOXHOUND_BINARY=/path/to/foxhound node event_handler.test.mjs [runs=1]
import {firefox} from 'playwright-core';
import {readFileSync} from 'node:fs';
import http from 'node:http';

const CODE = 'executed.push(this.dataset.case)';
const html = readFileSync(new URL('./event_handler.html', import.meta.url));

function serve() {
  const server = http.createServer((req, res) => {
    res.setHeader('content-type', 'text/html; charset=utf-8');
    res.end(html);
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
const url = `http://127.0.0.1:${server.address().port}/?q=${encodeURIComponent(CODE)}`;
let failures = 0;
for (let run = 1; run <= runs; run++) {
  for (const c of await casesOf(url)) {
    const ok = JSON.stringify(c.reports) === JSON.stringify(c.expected) && c.executed === c.runs;
    failures += ok ? 0 : 1;
    console.log(`run ${run} ${ok ? 'PASS' : 'FAIL'} | ${c.name} | expected ${JSON.stringify(c.expected)}, ` +
        `got ${JSON.stringify(c.reports)} | handler ran: ${c.executed}, expected ${c.runs}`);
  }
}
server.close();
console.log(failures ? `${failures} failing checks` : 'all checks passed');
process.exit(failures ? 1 : 0);
