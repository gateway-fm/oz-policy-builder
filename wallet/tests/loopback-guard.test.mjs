// The page server holds both loopback addresses of localhost:3000. The browser tries `[::1]:3000`
// first, so a process holding it would serve the page, read the session bearer from the URL and
// drive the wallet backend. The guard binds `[::1]` once per process, before Vite listens, hands what
// it accepts to the current Vite server in-process, and prints the launch URL only while it holds
// `[::1]` and that server listens on `127.0.0.1`. Ports and the launch directory are injected here
// only; vite.config.ts registers `loopbackGuard()` with neither (upstream-hardening.test.mjs).
import assert from 'node:assert/strict';
import { createServer as createHttpServer, get } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { loopbackGuard, loopbackGuardForTests, releaseLoopbackGuard } from '../overlay/files/src/policy-builder/client/loopback-guard.mjs';
import { BUILD_MARKER } from '../overlay/files/src/policy-builder/client/preview-gate.mjs';
import { writeLaunchUrl } from '../server/launch.mjs';

const url = (network = 'testnet', fill = 'a') => `http://localhost:3000/policy-builder#session=${fill.repeat(64)}&network=${network}`;
const listen = (server, options) => new Promise((resolve, reject) => {
  server.once('error', reject);
  server.listen(options, () => { server.off('error', reject); resolve(server); });
});
const close = (server) => new Promise((resolve) => (server.listening ? server.close(() => resolve()) : resolve()));
const IPV6 = await listen(createNetServer(), { host: '::1', port: 0, ipv6Only: true }).then(close, () => false) !== false;
const ipv6 = { skip: !IPV6 && 'this host has no IPv6 loopback' };

/** A port free on both loopback addresses. */
async function freePort() {
  for (let attempt = 0; attempt < 20; attempt++) {
    const probe = await listen(createNetServer(), { host: IPV6 ? '::1' : '127.0.0.1', port: 0, ipv6Only: IPV6 });
    const { port } = probe.address();
    await close(probe);
    const other = await listen(createNetServer(), { host: '127.0.0.1', port }).catch(() => null);
    if (other) { await close(other); return port; }
  }
  throw new Error('no free port on both loopback addresses');
}

async function until(condition, what, ms = 5000) {
  const deadline = Date.now() + ms;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}
const settle = () => new Promise((resolve) => setTimeout(resolve, 100));

/** A stand-in for a Vite dev or preview server: its HTTP server answers with `name`. */
function viteServer(t, name, config = {}) {
  const httpServer = createHttpServer((request, response) => response.end(`${name} ${request.headers.host}`));
  t.after(() => { httpServer.closeAllConnections(); return close(httpServer); });
  return { httpServer, config: { root: '/', build: { outDir: 'dist' }, ...config } };
}

const fetchFrom = (host, port) => new Promise((resolve, reject) => {
  const request = get({ host, port, path: '/', headers: { host: 'localhost:3000', connection: 'close' } }, (response) => {
    let body = '';
    response.on('data', (chunk) => { body += chunk; });
    response.on('end', () => resolve(body));
  });
  request.on('error', reject);
});

async function guard(t, options = {}) {
  const port = options.port ?? await freePort();
  const directory = join(realpathSync(mkdtempSync(join(tmpdir(), 'wallet-guard-'))), 'launch');
  t.after(() => rmSync(join(directory, '..'), { recursive: true, force: true }));
  t.after(() => releaseLoopbackGuard(port));
  const printed = []; const warnings = [];
  const plugin = loopbackGuardForTests({ port, directory, pollMs: 10, print: (line) => printed.push(line),
    warn: (line) => warnings.push(line), ...options });
  return { port, directory, printed, warnings, plugin };
}

test('vite.config.ts takes the guard with nothing configurable', () => {
  const plugin = loopbackGuard();
  assert.equal(plugin.name, 'ozpb-loopback-guard');
  assert.equal(typeof plugin.configureServer, 'function');
  assert.equal(typeof plugin.configurePreviewServer, 'function');
  assert.equal(loopbackGuard.length, 0);
});

test('a process already on [::1] makes the page server refuse to start, naming the address', ipv6, async (t) => {
  const g = await guard(t);
  const shadow = await listen(createNetServer(), { host: '::1', port: g.port, ipv6Only: true });
  t.after(() => close(shadow));
  await assert.rejects(g.plugin.configureServer(viteServer(t, 'page')), new RegExp(`\\[::1\\]:${g.port}`));
  await assert.rejects(g.plugin.configurePreviewServer(viteServer(t, 'page')), new RegExp(`\\[::1\\]:${g.port}`));
});

test('a host without an IPv6 loopback serves 127.0.0.1 alone and still prints the URL', async (t) => {
  const g = await guard(t, { ipv6Host: '2001:db8::1' });
  writeLaunchUrl(g.directory, 'testnet', url());
  const server = viteServer(t, 'page');
  await g.plugin.configureServer(server);
  await listen(server.httpServer, { host: '127.0.0.1', port: g.port });
  await until(() => g.printed.length === 1, 'the launch URL');
  assert.deepEqual(g.printed, [url()]);
});

test('a request arriving on [::1] is served by the current Vite server', ipv6, async (t) => {
  const g = await guard(t);
  const server = viteServer(t, 'page');
  await g.plugin.configureServer(server);
  await listen(server.httpServer, { host: '127.0.0.1', port: g.port });
  assert.equal(await fetchFrom('::1', g.port), 'page localhost:3000');
  assert.equal(await fetchFrom('127.0.0.1', g.port), 'page localhost:3000');
});

test('a restart does not bind [::1] again and hands it to the new server once that listens', ipv6, async (t) => {
  const g = await guard(t);
  const first = viteServer(t, 'first');
  await g.plugin.configureServer(first);
  await listen(first.httpServer, { host: '127.0.0.1', port: g.port });
  assert.equal(await fetchFrom('::1', g.port), 'first localhost:3000');
  // Vite's restart builds the new server, then closes the old one and listens again.
  const second = viteServer(t, 'second');
  await g.plugin.configureServer(second);
  assert.equal(await fetchFrom('::1', g.port), 'first localhost:3000', 'the old server, until the new one listens');
  await close(first.httpServer);
  await assert.rejects(fetchFrom('::1', g.port), 'while no server listens, a connection is closed');
  await listen(second.httpServer, { host: '127.0.0.1', port: g.port });
  assert.equal(await fetchFrom('::1', g.port), 'second localhost:3000');
  // Still held by this process: nobody else can take it.
  await assert.rejects(listen(createNetServer(), { host: '::1', port: g.port, ipv6Only: true }), { code: 'EADDRINUSE' });
});

test('a restart that fails before its new server listens leaves [::1] and the launch URL with the old server', ipv6, async (t) => {
  const g = await guard(t);
  writeLaunchUrl(g.directory, 'testnet', url());
  const first = viteServer(t, 'first');
  await g.plugin.configureServer(first);
  await listen(first.httpServer, { host: '127.0.0.1', port: g.port });
  // Vite's restart builds the new server first; a later plugin's hook then fails it, and the old server stays.
  await g.plugin.configureServer(viteServer(t, 'never listens'));
  assert.equal(await fetchFrom('::1', g.port), 'first localhost:3000');
  writeLaunchUrl(g.directory, 'testnet', url('testnet', 'b'));
  await until(() => g.printed.length === 2, 'the newer URL');
  assert.deepEqual(g.printed, [url(), url('testnet', 'b')]);
});

test('the URL is printed once, only after both addresses are held, and a newer one when it appears', ipv6, async (t) => {
  const g = await guard(t);
  writeLaunchUrl(g.directory, 'testnet', url());
  const server = viteServer(t, 'page');
  await g.plugin.configureServer(server);
  await settle();
  assert.deepEqual(g.printed, [], 'not before the page server listens on 127.0.0.1');
  await listen(server.httpServer, { host: '127.0.0.1', port: g.port });
  assert.deepEqual(g.printed, [url()], 'printed as soon as it listens');
  await settle();
  assert.deepEqual(g.printed, [url()], 'each URL once');
  writeLaunchUrl(g.directory, 'testnet', url('testnet', 'b'));
  await until(() => g.printed.length === 2, 'the newer URL');
  writeLaunchUrl(g.directory, 'testnet', url());
  await settle();
  assert.deepEqual(g.printed, [url(), url('testnet', 'b')]);
  // A page server that stops listening prints nothing more.
  await close(server.httpServer);
  writeLaunchUrl(g.directory, 'testnet', url('testnet', 'c'));
  await settle();
  assert.equal(g.printed.length, 2);
  assert.deepEqual(g.warnings, []);
});

test('the URL is not printed while the page server listens anywhere but 127.0.0.1 on its port', ipv6, async (t) => {
  const g = await guard(t);
  writeLaunchUrl(g.directory, 'testnet', url());
  const server = viteServer(t, 'page');
  await g.plugin.configureServer(server);
  await listen(server.httpServer, { host: '127.0.0.1', port: 0 });
  await settle();
  assert.deepEqual(g.printed, []);
  assert.match(g.warnings.join('\n'), new RegExp(`not 127\\.0\\.0\\.1:${g.port}`));
});

test('the preview server prints the URL for the network its build recorded', ipv6, async (t) => {
  const g = await guard(t);
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'wallet-guard-build-')));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, 'dist', 'client'), { recursive: true });
  writeFileSync(join(root, 'dist', 'client', BUILD_MARKER), 'mainnet');
  writeLaunchUrl(g.directory, 'testnet', url('testnet'));
  writeLaunchUrl(g.directory, 'mainnet', url('mainnet'));
  const server = viteServer(t, 'preview', { root, environments: { client: { build: { outDir: 'dist/client' } } } });
  await g.plugin.configurePreviewServer(server);
  await listen(server.httpServer, { host: '127.0.0.1', port: g.port });
  assert.deepEqual(g.printed, [url('mainnet')]);
});

test('a refused launch directory prints no URL and says why once', ipv6, async (t) => {
  const g = await guard(t);
  mkdirSync(g.directory, { mode: 0o755 });
  writeFileSync(join(g.directory, 'testnet.url'), url(), { mode: 0o600 });
  const server = viteServer(t, 'page');
  await g.plugin.configureServer(server);
  await listen(server.httpServer, { host: '127.0.0.1', port: g.port });
  await settle();
  assert.deepEqual(g.printed, []);
  assert.equal(g.warnings.length, 1);
  assert.match(g.warnings[0], /can be read or written by other users/);
  assert.equal(g.warnings[0].includes('session='), false);
});

test('a process that takes [::1] before the page server gets no session: the page server refuses and prints nothing', ipv6, async (t) => {
  const g = await guard(t);
  // The backend has left its launch URL, and another local process holds [::1] first. The bearer is in
  // the URL's fragment, which a browser does not send: that process gets it only by serving the page of
  // a URL someone opens, and the URL is opened only once the page server prints it.
  writeLaunchUrl(g.directory, 'testnet', url());
  const shadow = await listen(createNetServer(), { host: '::1', port: g.port, ipv6Only: true });
  t.after(() => close(shadow));
  const server = viteServer(t, 'page');
  await assert.rejects(g.plugin.configureServer(server), /another process holds \[::1\]:\d+/);
  // Even if the page server's IPv4 listener came up regardless, nothing is printed: the guard holds no address.
  await listen(server.httpServer, { host: '127.0.0.1', port: g.port });
  await settle();
  assert.deepEqual(g.printed, []);
});
