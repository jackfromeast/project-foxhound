// Checks that a proxy with a password gets it with the first request, so that
// no 407 looks like an answer of the site, and that nobody else gets it: no
// site, no other proxy, and no list of request headers.
//
// Usage:
//   npm install
//   FOXHOUND_BINARY=/path/to/foxhound node --test proxy_password.test.mjs
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import {after, before, test} from 'node:test';
import {firefox} from 'playwright-core';
import {listen} from './server.mjs';

const CERTIFICATE = new URL('../../../testing/xpcshell/moz-http2/http2-cert', import.meta.url).pathname;
const different = (list) => [...new Set(list)];
const basic = (username, password) => `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`;

let browser;

before(async () => {
  browser = await firefox.launch({executablePath: process.env.FOXHOUND_BINARY});
});

after(() => browser?.close());

/** Starts a site and gives its port and the Proxy-Authorization of each request. */
async function startSite(protocol = http, options = {}) {
  const got = [];
  const port = await listen(protocol.createServer(options, (request, response) => {
    got.push(request.headers['proxy-authorization']);
    response.writeHead(200, {'content-type': 'text/html'}).end('<p>site');
  }));
  return {port, got};
}

/**
 * Starts a proxy that wants a password and gives its address and the
 * Proxy-Authorization of each request. It answers for every site, sends
 * /redirect to `location`, and connects each tunnel to `tunnelTo`.
 */
async function startProxy({username, password, location, tunnelTo}) {
  const got = [];
  const refuses = ({headers}) => got.push(headers['proxy-authorization']) && got.at(-1) !== basic(username, password);
  const proxy = http.createServer((request, response) => {
    if (refuses(request)) {
      response.writeHead(407, {'proxy-authenticate': 'Basic realm="proxy"'}).end();
    } else if (request.url.endsWith('/redirect')) {
      response.writeHead(302, {location}).end();
    } else {
      response.writeHead(200, {'content-type': 'text/html'}).end('<p>proxy');
    }
  });
  proxy.on('connect', (request, socket) => {
    if (refuses(request)) {
      socket.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="proxy"\r\n\r\n');
      return;
    }
    const tunnel = net.connect(tunnelTo, '127.0.0.1', () => socket.write('HTTP/1.1 200 OK\r\n\r\n'));
    tunnel.on('error', () => socket.destroy()).pipe(socket);
    socket.on('error', () => tunnel.destroy()).pipe(tunnel);
  });
  return {server: `http://127.0.0.1:${await listen(proxy)}`, got};
}

/** Loads a page through a proxy and gives the answers and the request headers that Playwright tells. */
async function load(t, proxy, url, from = browser) {
  const context = await from.newContext({proxy, ignoreHTTPSErrors: true});
  t.after(() => context.close());
  const page = await context.newPage();
  const answers = [];
  const told = [];
  page.on('request', (request) => told.push(request));
  page.on('response', (response) => answers.push(response.status()));
  await page.goto(url);
  const names = (await Promise.all(told.map((request) => request.allHeaders()))).flatMap(Object.keys);
  return {answers, names, text: await page.innerText('p')};
}

test('a plain request has the password at once, and no header list has it', async (t) => {
  const login = {username: 'näme', password: 'pass:wörd €'};
  const {server, got} = await startProxy(login);
  const {answers, names, text} = await load(t, {server, ...login}, 'http://site.test/');
  assert.deepEqual(answers, [200]);
  assert.equal(text, 'proxy');
  assert.deepEqual(different(got), [basic(login.username, login.password)]);
  assert.ok(names.includes('host') && !names.includes('proxy-authorization'), `${names}`);
});

test('a tunnel has the password at once, and the site in it does not get it', async (t) => {
  const login = {username: 'name', password: 'password'};
  const site = await startSite(https, {key: readFileSync(`${CERTIFICATE}.key`), cert: readFileSync(`${CERTIFICATE}.pem`)});
  const {server, got} = await startProxy({...login, tunnelTo: site.port});
  const {answers, names, text} = await load(t, {server, ...login}, 'https://site.test/');
  assert.deepEqual(answers, [200]);
  assert.equal(text, 'site');
  assert.deepEqual(different(got), [basic(login.username, login.password)]);
  assert.deepEqual(different(site.got), [undefined]);
  assert.ok(!names.includes('proxy-authorization'), `${names}`);
});

test('a site that is reached without the proxy does not get the password', async (t) => {
  const login = {username: 'name', password: 'password'};
  const site = await startSite();
  const location = `http://localhost:${site.port}/`;
  const {server, got} = await startProxy({...login, location});
  const proxy = {server, ...login, bypass: 'localhost'};
  assert.deepEqual((await load(t, proxy, location)).answers, [200]);
  assert.equal(got.length, 0, 'the proxy was not asked');
  const {answers, text} = await load(t, proxy, 'http://site.test/redirect');
  assert.deepEqual(answers, [302, 200]);
  assert.equal(text, 'site');
  assert.deepEqual(different(site.got), [undefined]);
});

test('a request that a script moves away from the proxy leaves the password behind', async (t) => {
  const login = {username: 'name', password: 'password'};
  const [site, otherProxy] = [await startSite(), await startSite()];
  const {server} = await startProxy(login);
  const script = `function FindProxyForURL(url, host) { return host === 'other.test' ? 'PROXY 127.0.0.1:${otherProxy.port}' : 'DIRECT'; }`;
  const both = await firefox.launch({executablePath: process.env.FOXHOUND_BINARY, firefoxUserPrefs: {
    'network.proxy.type': 2,
    'network.proxy.autoconfig_url': `data:application/x-ns-proxy-autoconfig,${encodeURIComponent(script)}`,
  }});
  t.after(() => both.close());
  const context = await both.newContext({proxy: {server, ...login, bypass: 'localhost,other.test'}});
  const page = await context.newPage();
  await context.route('**/to-site', (route) => route.continue({url: `http://localhost:${site.port}/`}));
  await context.route('**/to-other-proxy', (route) => route.continue({url: 'http://other.test/'}));
  for (const path of ['/to-site', '/to-other-proxy', '/', '/to-site', '/to-other-proxy']) {
    await page.goto(`http://site.test${path}`);
  }
  assert.deepEqual(different(site.got), [undefined]);
  assert.deepEqual(different(otherProxy.got), [undefined]);
});

test('the proxies of a browser and of its contexts get their own passwords', async (t) => {
  const [one, two] = [{username: 'one', password: '1'}, {username: 'two', password: '2'}];
  const [first, second] = [await startProxy(one), await startProxy(two)];
  const both = await firefox.launch({executablePath: process.env.FOXHOUND_BINARY, proxy: {server: first.server, ...one}});
  t.after(() => both.close());
  for (const proxy of [undefined, {server: second.server, ...two}, undefined]) {
    assert.deepEqual((await load(t, proxy, 'http://site.test/', both)).answers, [200]);
  }
  assert.deepEqual(different(first.got), [basic('one', '1')]);
  assert.deepEqual(different(second.got), [basic('two', '2')]);
});

test('a proxy that nobody gave a password for gets none', async (t) => {
  const {server, got} = await startProxy({username: 'name', password: 'password'});
  const context = await browser.newContext({proxy: {server}});
  t.after(() => context.close());
  const page = await context.newPage();
  await assert.rejects(page.goto('http://site.test/'), /NS_ERROR_PROXY/);
  assert.equal(got[0], undefined);
});

test('a proxy that wants Digest gets it', async (t) => {
  const login = {username: 'name', password: 'password'};
  const md5 = (text) => createHash('md5').update(text).digest('hex');
  const got = [];
  const port = await listen(http.createServer((request, response) => {
    const header = request.headers['proxy-authorization'] ?? '';
    const {uri, response: proof} = Object.fromEntries(Array.from(header.matchAll(/(\w+)="([^"]*)"/g), ([, name, value]) => [name, value]));
    const right = md5(`${md5('name:proxy:password')}:nonce:${md5(`GET:${uri}`)}`);
    got.push(header.split(' ')[0]);
    if (proof === right) {
      response.writeHead(200, {'content-type': 'text/html'}).end('<p>proxy');
    } else {
      response.writeHead(407, {'proxy-authenticate': 'Digest realm="proxy", nonce="nonce"'}).end();
    }
  }));
  const {answers} = await load(t, {server: `http://127.0.0.1:${port}`, ...login}, 'http://site.test/');
  assert.equal(answers.at(-1), 200, `${answers}, the proxy got ${got}`);
});
