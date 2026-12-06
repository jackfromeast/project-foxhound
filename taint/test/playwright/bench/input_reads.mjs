// Runs input_reads.html in Foxhound builds and prints the median time of each
// case. Every case runs in a fresh page, and the builds alternate per round.
// A build may set prefs after a '?', as in
// on=/path/to/foxhound?tainting.input_report.enabled=true.
//
// Usage:
//   node bench/input_reads.mjs <rounds> <label>=<foxhound binary>[?<pref>=<value>&...] [...]
import {firefox} from 'playwright-core';
import {readFileSync} from 'node:fs';
import http from 'node:http';

const rounds = Number(process.argv[2]);
const builds = process.argv.slice(3).map((arg) => {
  const [label, rest] = [arg.slice(0, arg.indexOf('=')), arg.slice(arg.indexOf('=') + 1)];
  const [binary, query] = rest.split('?');
  const prefs = {};
  for (const [name, value] of new URLSearchParams(query ?? '')) {
    prefs[name] = value === 'true' ? true : value === 'false' ? false : value;
  }
  return [label, binary, prefs];
});
const html = readFileSync(new URL('./input_reads.html', import.meta.url));
const server = http.createServer((req, res) => {
  res.setHeader('content-type', 'text/html; charset=utf-8');
  res.end(html);
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const url = `http://127.0.0.1:${server.address().port}/?q=1&fxdecoy=1`;

const median = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const results = {};
for (let round = 0; round < rounds; round++) {
  for (const [label, binary, prefs] of builds) {
    const browser = await firefox.launch({
      headless: true,
      executablePath: binary,
      firefoxUserPrefs: {'tainting.active': true, 'privacy.reduceTimerPrecision': false, ...prefs},
    });
    const context = await browser.newContext();
    const probe = await context.newPage();
    await probe.goto(url);
    const names = await probe.evaluate(() => window.caseNames);
    await probe.close();
    for (const name of names) {
      const page = await context.newPage();
      let records = 0;
      await page.exposeFunction('__countRecords', (n) => { records += n; });
      await page.addInitScript(() => window.addEventListener('__inputreport',
          (e) => window.__countRecords?.(e.detail.records.length), true));
      await page.goto(url);
      const ms = await page.evaluate((n) => window.runCase(n), name);
      ((results[name] ??= {})[label] ??= {ms: [], records}).ms.push(ms);
      await page.close();
    }
    await browser.close();
  }
}
server.close();
for (const [name, byLabel] of Object.entries(results)) {
  const cells = Object.entries(byLabel).map(([label, r]) =>
    `${label}: ${median(r.ms).toFixed(1)} ms (min ${Math.min(...r.ms).toFixed(1)}, max ` +
    `${Math.max(...r.ms).toFixed(1)}, records ${r.records})`);
  console.log(`${name} | ${cells.join(' | ')}`);
}
