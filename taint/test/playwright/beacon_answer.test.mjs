// Checks that a beacon to another origin that the server answered is no failed
// request. Known failure: Firefox drops the answer of a beacon as it drops one
// that a page may not read, and Playwright is told of a failed request.
//
// Usage, with Node 24.14 or later:
//   npm install
//   FOXHOUND_BINARY=/path/to/foxhound node --test beacon_answer.test.mjs
import assert from 'node:assert/strict';
import http from 'node:http';
import {test} from 'node:test';
import {firefox} from 'playwright-core';
import {listen} from './server.mjs';

/** Gives the errors of the requests of a page that sends a beacon, once the server answered it. */
async function errorsOfABeacon() {
  let answered;
  const answer = new Promise((resolve) => { answered = resolve; });
  const port = await listen(http.createServer((request, response) => {
    const beacon = request.method === 'POST';
    response.writeHead(200, {'content-type': beacon ? 'application/json' : 'text/html'});
    response.end(beacon ? '{}' : '<p>page', beacon ? answered : undefined);
  }));
  const browser = await firefox.launch({executablePath: process.env.FOXHOUND_BINARY});
  try {
    const page = await browser.newPage();
    const errors = [];
    page.on('requestfailed', (request) => errors.push(request.failure().errorText));
    await page.goto(`http://localhost:${port}/`);
    await page.evaluate((url) => navigator.sendBeacon(url, 'x'), `http://127.0.0.1:${port}/beacon`);
    await answer;
    await page.waitForTimeout(1000);
    return errors;
  } finally {
    await browser.close();
  }
}

const errors = await errorsOfABeacon();

test('an answered beacon has not failed', {expectFailure: 'Firefox cancels it with NS_ERROR_FAILURE'}, () => {
  assert.deepEqual(errors, []);
});
