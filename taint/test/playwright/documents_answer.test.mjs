// Checks that every document answers `evaluate()` and has the init scripts and
// the bindings of its context, however it came: as the page of an error, as a
// frame that a header refused, or as the text of a `javascript:` address.
//
// Usage:
//   npm install
//   FOXHOUND_BINARY=/path/to/foxhound node --test documents_answer.test.mjs
import assert from 'node:assert/strict';
import http from 'node:http';
import {after, before, test} from 'node:test';
import {firefox} from 'playwright-core';
import {listen} from './server.mjs';

// Long enough for a busy machine. A document without a context never answers.
const ANSWER_MS = 5000;
const REFUSALS = {
  '/x-frame-options': {'x-frame-options': 'DENY'},
  '/frame-ancestors': {'content-security-policy': "frame-ancestors 'none'"},
};

let browser;
let origin;

before(async () => {
  const port = await listen(http.createServer((request, response) => {
    if (request.url === '/dropped') {
      request.socket.destroy();
      return;
    }
    const framed = /^\/holds(\/.*)/.exec(request.url)?.[1];
    response.writeHead(200, {'content-type': 'text/html', ...REFUSALS[request.url]});
    response.end(framed ? `<iframe src="${framed}"></iframe>` : '<p>page');
  }));
  origin = `http://127.0.0.1:${port}`;
  browser = await firefox.launch({executablePath: process.env.FOXHOUND_BINARY});
});

after(() => browser?.close());

/** Gives the answer of a page or frame, or `no answer`. */
function answerOf(frame, asked) {
  let timer;
  return Promise.race([frame.evaluate(asked), new Promise((resolve) => {
    timer = setTimeout(() => resolve('no answer'), ANSWER_MS);
  })]).finally(() => clearTimeout(timer));
}

for (const path of [...Object.keys(REFUSALS), '/dropped']) {
  test(`a frame that shows an error page answers: ${path}`, async () => {
    const page = await browser.newPage();
    await page.goto(`${origin}/holds${path}`);
    await page.waitForTimeout(500);
    assert.equal(await answerOf(page.frames()[1], () => typeof document), 'object');
  });
}

test('a page answers after a javascript: address wrote its text', async () => {
  const page = await browser.newPage();
  await page.goto(origin);
  await page.evaluate(() => { location.href = "javascript:'<b>text</b>'"; });
  await page.waitForTimeout(500);
  assert.equal(await answerOf(page, () => document.body.innerText), 'text');
});

test('a frame answers after a javascript: address wrote its text', async () => {
  const page = await browser.newPage();
  await page.goto(`${origin}/holds/framed`);
  await page.evaluate(() => { document.querySelector('iframe').src = "javascript:'<b>text</b>'"; });
  await page.waitForTimeout(500);
  assert.equal(await answerOf(page.frames()[1], () => document.body.innerText), 'text');
});

test('a popup whose address is a javascript: text is told, answers and has the init scripts', async (t) => {
  const context = await browser.newContext();
  t.after(() => context.close());
  await context.addInitScript(() => { window.fromInit = true; });
  const page = await context.newPage();
  await page.goto(origin);
  const told = context.waitForEvent('page', {timeout: ANSWER_MS});
  await page.evaluate(() => { open("javascript:'<b>text</b>'"); });
  assert.deepEqual(await answerOf(await told, () => [document.body.innerText, window.fromInit]), ['text', true]);
});

test('the text of a javascript: address has the init scripts and the bindings', async (t) => {
  const context = await browser.newContext();
  t.after(() => context.close());
  const calls = [];
  await context.exposeBinding('mark', (source, text) => calls.push(text));
  await context.addInitScript(() => { window.fromInit = true; });
  const page = await context.newPage();
  await page.goto(`${origin}/holds/framed`);
  await page.evaluate(() => {
    document.querySelector('iframe').src =
        "javascript:'<img src=x onerror=\"parent.seen = window.fromInit; mark(1)\">'";
  });
  await page.waitForTimeout(1000);
  assert.equal(await answerOf(page, () => window.seen), true);
  assert.deepEqual(calls, [1]);
});

test('an init script runs once in a document that writes itself again', async (t) => {
  const context = await browser.newContext();
  t.after(() => context.close());
  const runs = [];
  await context.exposeBinding('run', (source, url) => runs.push(url));
  await context.addInitScript(() => window.run(location.pathname));
  const page = await context.newPage();
  await page.goto(`${origin}/written`);
  await page.evaluate(() => {
    document.open();
    document.write('<p>new');
    document.close();
  });
  await page.waitForTimeout(500);
  assert.deepEqual(runs.filter((path) => path === '/written'), ['/written']);
  assert.equal(await answerOf(page, () => document.body.innerText), 'new');
});
