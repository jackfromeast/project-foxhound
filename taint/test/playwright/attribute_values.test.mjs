// Checks through Playwright that attribute values keep their own taint: a
// tainted class or part read back into innerHTML reports, and the style
// attribute cache neither moves taint to an untainted element nor drops it
// from a tainted one. Each case must report exactly its expected sinks.
// getAttribute is a taint source of its own (element.attribute), which is
// turned off so that each read shows only the taint of the value.
//
// Usage:
//   npm install
//   FOXHOUND_BINARY=/path/to/foxhound node attribute_values.test.mjs [runs=1]
import {firefox} from 'playwright-core';
import {readFileSync} from 'node:fs';
import http from 'node:http';

const PAYLOAD = '<img src=x onerror="executed.push(this.parentNode.dataset.case)">';
const html = readFileSync(new URL('./attribute_values.html', import.meta.url), 'utf8')
    .replace('PLAIN_PAYLOAD', JSON.stringify(PAYLOAD));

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
    firefoxUserPrefs: {'tainting.active': true, 'tainting.source.element.attribute': false},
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
const url = `http://127.0.0.1:${server.address().port}/?q=${encodeURIComponent(PAYLOAD)}`;
let failures = 0;
for (let run = 1; run <= runs; run++) {
  for (const c of await casesOf(url)) {
    const ok = JSON.stringify(c.reports) === JSON.stringify(c.expected);
    failures += ok ? 0 : 1;
    console.log(`run ${run} ${ok ? 'PASS' : 'FAIL'} | ${c.name} | expected ${JSON.stringify(c.expected)}, ` +
        `got ${JSON.stringify(c.reports)} | payload ran: ${c.executed}`);
  }
}
server.close();
console.log(failures ? `${failures} failing checks` : 'all checks passed');
process.exit(failures ? 1 : 0);
