// Runs Speedometer 3 from third_party/webkit/PerformanceTests/Speedometer3 in
// Foxhound builds, alternating the builds per round, and prints each score
// with the taint reports of the run, counted in all frames per sink.
//
// A build may set prefs after a '?', as in
// on=/path/to/foxhound?tainting.input_report.enabled=true.
//
// Usage:
//   node bench/speedometer.mjs <rounds> <iterations> <label>=<foxhound binary>[?<pref>=<value>&...] [...]
import {firefox} from 'playwright-core';
import {createReadStream, existsSync, statSync} from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)),
    '../../../../third_party/webkit/PerformanceTests/Speedometer3');
const rounds = Number(process.argv[2]);
const iterations = Number(process.argv[3]);
const builds = process.argv.slice(4).map((arg) => {
  const [label, rest] = [arg.slice(0, arg.indexOf('=')), arg.slice(arg.indexOf('=') + 1)];
  const [binary, query] = rest.split('?');
  const prefs = {};
  for (const [name, value] of new URLSearchParams(query ?? '')) {
    prefs[name] = value === 'true' ? true : value === 'false' ? false : value;
  }
  return [label, binary, prefs];
});
const types = {'.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript',
  '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png',
  '.woff2': 'font/woff2', '.wasm': 'application/wasm'};
const server = http.createServer((req, res) => {
  let file = path.join(root, decodeURIComponent(new URL(req.url, 'http://localhost').pathname));
  if (existsSync(file) && statSync(file).isDirectory()) {
    file = path.join(file, 'index.html');
  }
  if (!file.startsWith(root) || !existsSync(file)) {
    res.statusCode = 404;
    res.end();
    return;
  }
  res.setHeader('content-type', types[path.extname(file)] ?? 'application/octet-stream');
  createReadStream(file).pipe(res);
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const url = `http://127.0.0.1:${server.address().port}/index.html?startAutomatically&iterationCount=${iterations}`;

for (let round = 1; round <= rounds; round++) {
  for (const [label, binary, prefs] of builds) {
    const browser = await firefox.launch({
      headless: true,
      executablePath: binary,
      firefoxUserPrefs: {'tainting.active': true, ...prefs},
    });
    const context = await browser.newContext({viewport: {width: 1280, height: 900}});
    const page = await context.newPage();
    const bySink = {};
    let inputRecords = 0;
    await page.exposeFunction('__countReport', (sink) => { bySink[sink] = (bySink[sink] ?? 0) + 1; });
    await page.exposeFunction('__countInputRecords', (n) => { inputRecords += n; });
    await page.addInitScript(() => {
      window.addEventListener('__taintreport', (e) => window.__countReport?.(e.detail.sink));
      window.addEventListener('__inputreport',
          (e) => window.__countInputRecords?.(e.detail.records.length), true);
    });
    await page.goto(url);
    await page.waitForFunction(() => document.getElementById('result-number')?.textContent.trim(),
        null, {timeout: 3600000, polling: 1000});
    const score = await page.evaluate(() => document.getElementById('result-number').textContent.trim());
    const total = Object.values(bySink).reduce((a, b) => a + b, 0);
    console.log(`round ${round} | ${label} | score ${score} | reports in all frames ${total} ` +
        `| input records ${inputRecords} ` + JSON.stringify(bySink));
    await browser.close();
  }
}
server.close();
