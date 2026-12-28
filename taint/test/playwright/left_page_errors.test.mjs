// Checks that a page that is left while its scripts still load reports no
// errors. Known failure: Firefox runs the error handlers of the loads that it
// stops, so each navigation can look like a broken page. Chromium does not.
//
// Usage, with Node 24.14 or later:
//   npm install
//   FOXHOUND_BINARY=/path/to/foxhound node --test left_page_errors.test.mjs
import assert from 'node:assert/strict';
import http from 'node:http';
import {test} from 'node:test';
import {firefox} from 'playwright-core';
import {listen} from './server.mjs';

const PAGE = `<p>page<script>
  const chunk = document.createElement('script');
  chunk.src = '/never.js';
  chunk.onerror = () => { throw new Error('the chunk did not load'); };
  document.head.append(chunk);
  import('/never.mjs');
  fetch('/never.json');
</script>`;

/** Gives the errors of a page that is left while three of its loads have no answer. */
async function errorsOfALeftPage() {
  const waiting = [];
  const port = await listen(http.createServer((request, response) => {
    if (request.url.startsWith('/never')) {
      waiting.push(request.url);
      return;
    }
    response.writeHead(200, {'content-type': 'text/html'});
    response.end(request.url === '/' ? PAGE : '<p>next');
  }));
  const browser = await firefox.launch({executablePath: process.env.FOXHOUND_BINARY});
  try {
    const page = await browser.newPage();
    await page.goto(`http://localhost:${port}/`, {waitUntil: 'commit'});
    await page.waitForTimeout(500);
    assert.deepEqual(waiting.sort(), ['/never.js', '/never.json', '/never.mjs']);
    const errors = [];
    page.on('pageerror', (error) => errors.push(error.message));
    await page.goto(`http://localhost:${port}/next`);
    await page.waitForTimeout(500);
    return errors;
  } finally {
    await browser.close();
  }
}

const errors = await errorsOfALeftPage();

test('leaving a page is no error of the page', {expectFailure: 'Firefox stops the loads and tells the page'}, () => {
  assert.deepEqual(errors, []);
});
