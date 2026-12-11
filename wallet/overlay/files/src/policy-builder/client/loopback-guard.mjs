// Holds both loopback addresses of the page server's port. A browser opening the launch URL
// (`http://localhost:3000/...`) tries `[::1]:3000` first, so another local process holding it would
// serve the page, read the session bearer from the URL and drive the wallet backend with it. Vite binds
// 127.0.0.1:3000 itself; this plugin binds `[::1]:3000` in the hooks Vite awaits before it listens, once
// per process (a restart builds the new server in the same process and keeps the address), and hands
// every connection it accepts in-process to the server that last started listening, while it still
// listens; with none listening, the connection is closed. It prints the launch URL the backend
// left (#wallet-launch) only while it holds `[::1]` (or the host has no IPv6 loopback) and the server
// listens on 127.0.0.1:3000. Used by vite.config.ts only.
import { createServer } from 'node:net';
import { resolve } from 'node:path';
import { launchDirectory, readLaunchUrl } from '#wallet-launch';
import { builtNetwork } from './preview-gate.mjs';

const PAGE_HOST = '127.0.0.1';
// Process-wide, because Vite bundles and imports vite.config.ts again on a restart.
const HELD = Symbol.for('ozpb.policy-builder.loopback-guard');
// The host has no IPv6 loopback, so no process can hold `[::1]` and no browser connects to it.
const NO_IPV6 = new Set(['EADDRNOTAVAIL', 'EAFNOSUPPORT']);

const guards = () => (globalThis[HELD] ??= new Map());
const where = (address) => (typeof address === 'string' ? address
  : address?.family === 'IPv6' ? `[${address.address}]:${address.port}` : `${address?.address}:${address?.port}`);

/** The page server's guard, registered first in vite.config.ts. */
export function loopbackGuard() {
  return loopbackGuardForTests();
}

/** Tests only: the port, the IPv6 address, the launch directory, the poll interval and the output are injected. */
export function loopbackGuardForTests(options = {}) {
  const settings = { port: 3000, ipv6Host: '::1', directory: launchDirectory(), pollMs: 500,
    print: (url) => process.stdout.write(`\n  Policy Builder session (open it in your browser): ${url}\n\n`),
    warn: (line) => process.stderr.write(`${line}\n`), ...options };
  return {
    name: 'ozpb-loopback-guard',
    async configureServer(server) {
      await guard(settings, server.httpServer, 'testnet');
    },
    async configurePreviewServer(server) {
      const { config } = server;
      const client = config.environments?.client?.build?.outDir ?? config.build.outDir;
      await guard(settings, server.httpServer, builtNetwork(resolve(config.root, client)));
    },
  };
}

/** Tests only: closes the guard's `[::1]` listener for `port` and forgets its state. */
export function releaseLoopbackGuard(port) {
  const state = guards().get(port);
  if (!state) return;
  guards().delete(port);
  clearInterval(state.timer);
  state.current = null;
  state.listener?.close();
}

async function guard(settings, httpServer, network) {
  if (!httpServer) throw new Error('The Policy Builder page server runs only as Vite\'s own HTTP server, not in middleware mode.');
  const state = hold(settings);
  await state.bound;
  // A restart builds its new server before it closes the old one, and may fail in between: the new server
  // takes `[::1]` only once it listens.
  httpServer.on('listening', () => {
    state.current = { httpServer, network };
    poll(state);
  });
}

/** The process's hold on `[ipv6Host]:port`: bound once, never closed by a restart. */
function hold(settings) {
  let state = guards().get(settings.port);
  if (state) return state;
  state = { ...settings, listener: null, held: false, current: null, printed: new Set(), noted: null };
  state.bound = bind(state).catch((error) => {
    if (guards().get(settings.port) === state) releaseLoopbackGuard(settings.port);
    throw error;
  });
  state.timer = setInterval(() => poll(state), state.pollMs).unref();
  guards().set(settings.port, state);
  return state;
}

function bind(state) {
  const address = `[${state.ipv6Host}]:${state.port}`;
  return new Promise((resolveBind, rejectBind) => {
    // Handed over in the tick it is accepted, before any of its bytes are read.
    const listener = createServer((socket) => {
      const target = state.current?.httpServer;
      if (target?.listening) target.emit('connection', socket); else socket.destroy();
    });
    listener.once('error', (error) => {
      if (NO_IPV6.has(error.code)) { state.held = true; resolveBind(); return; }
      rejectBind(new Error(error.code === 'EADDRINUSE'
        ? `The page server cannot start: another process holds ${address}, the IPv6 address of localhost:${state.port}, `
          + 'and a browser opening the launch URL would reach that process first. Stop it '
          + `(\`lsof -nP -iTCP:${state.port} -sTCP:LISTEN\` names it) and start the page server again.`
        : `The page server cannot start: it cannot hold ${address}, the IPv6 address of localhost:${state.port} (${error.code}).`));
    });
    listener.listen({ host: state.ipv6Host, port: state.port, ipv6Only: true }, () => {
      listener.removeAllListeners('error');
      // An accept error (for example too many open files) loses that one connection only.
      listener.on('error', () => {});
      listener.once('close', () => { state.held = false; });
      listener.unref();
      state.listener = listener;
      state.held = true;
      resolveBind();
    });
  });
}

/** Prints a launch URL not printed before, only while both addresses of the page server's port are held. */
function poll(state) {
  const current = state.current;
  if (!state.held || !current?.httpServer.listening) return;
  const address = current.httpServer.address();
  if (address?.address !== PAGE_HOST || address.port !== state.port) {
    note(state, `The page server listens on ${where(address)}, not ${PAGE_HOST}:${state.port}: the launch URL is not printed.`);
    return;
  }
  let url;
  try { url = readLaunchUrl(state.directory, current.network); } catch (error) {
    note(state, `The launch URL is not printed. ${error.message}`);
    return;
  }
  state.noted = null;
  if (url !== null && !state.printed.has(url)) {
    state.printed.add(url);
    state.print(url);
  }
}

/** Each distinct problem once, until it clears. */
function note(state, line) {
  if (state.noted === line) return;
  state.noted = line;
  state.warn(line);
}
