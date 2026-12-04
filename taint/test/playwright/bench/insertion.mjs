// Runs insertion.html in Foxhound builds and prints the median time of each
// case. Every case runs in a fresh page, and the builds alternate per round.
//
// Usage:
//   node bench/insertion.mjs <rounds> <label>=<foxhound binary> [...]
import {firefox} from 'playwright-core';
import {readFileSync} from 'node:fs';
import http from 'node:http';

const rounds = Number(process.argv[2]);
const builds = process.argv.slice(3).map((arg) => arg.split('='));
const html = readFileSync(new URL('./insertion.html', import.meta.url));
const server = http.createServer((req, res) => {
  res.setHeader('content-type', 'text/html; charset=utf-8');
  res.end(html);
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const url = `http://127.0.0.1:${server.address().port}/`;

const median = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const results = {};
for (let round = 0; round < rounds; round++) {
  for (const [label, binary] of builds) {
    const browser = await firefox.launch({
      headless: true,
      executablePath: binary,
      firefoxUserPrefs: {'tainting.active': true, 'privacy.reduceTimerPrecision': false},
    });
    const context = await browser.newContext();
    const probe = await context.newPage();
    await probe.goto(url);
    const names = await probe.evaluate(() => window.caseNames);
    await probe.close();
    for (const name of names) {
      const page = await context.newPage();
      await page.goto(url);
      const ms = await page.evaluate((n) => window.runCase(n), name);
      const reports = await page.evaluate(() => window.reportCount);
      ((results[name] ??= {})[label] ??= {ms: [], reports}).ms.push(ms);
      await page.close();
    }
    await browser.close();
  }
}
server.close();
for (const [name, byLabel] of Object.entries(results)) {
  const cells = Object.entries(byLabel).map(([label, r]) =>
    `${label}: ${median(r.ms).toFixed(1)} ms (min ${Math.min(...r.ms).toFixed(1)}, max ` +
    `${Math.max(...r.ms).toFixed(1)}, reports ${r.reports})`);
  console.log(`${name} | ${cells.join(' | ')}`);
}
