// Each session runs from private copies of the configured programs (config.mjs
// `snapshotWalletPrograms`), in `wallet-session-*/programs` under the work root, and records its
// backend's process ID. A stopped backend removes its own copies; one killed leaves them, and the next
// backend that holds the port removes them once no process with the recorded ID runs.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { join } from 'node:path';
import test from 'node:test';
import { removeStalePrograms } from '../server/main.mjs';
import { backend, freePort, root, stalledRequest, until } from './fixtures/backend-command.mjs';

const sessions = (workRoot) => readdirSync(workRoot).filter((name) => name.startsWith('wallet-session-')).sort();
const copied = (workRoot, session) => existsSync(join(workRoot, session, 'programs'));

test('only copies this wallet made are removed: never the current session\'s, a link, or a directory holding anything else', (t) => {
  const workRoot = root(t, 'wallet-programs-');
  const outside = root(t, 'wallet-programs-outside-');
  const session = (name, files = ['ozpb', 'stellar', 'ozpb-execution-runtime'], directory = workRoot) => {
    const programs = join(directory, name, 'programs');
    mkdirSync(programs, { recursive: true, mode: 0o700 });
    for (const file of files) writeFileSync(join(programs, file), '#!/bin/sh\n', { mode: 0o500 });
    mkdirSync(join(directory, name, 'journal'), { mode: 0o700 });
    return programs;
  };
  const killed = session('wallet-session-killed');
  const partial = session('wallet-session-partial', ['ozpb']);
  const current = session('wallet-session-current');
  const other = session('wallet-session-other', ['ozpb', 'notes.txt']);
  const nested = session('wallet-session-nested', ['stellar']);
  mkdirSync(join(nested, 'ozpb'));
  const unnamed = session('another-session');
  // A link named as a session, to copies outside the work root; a session whose `programs` is a link.
  const linked = session('wallet-session-target', ['ozpb'], outside);
  symlinkSync(join(outside, 'wallet-session-target'), join(workRoot, 'wallet-session-link'));
  mkdirSync(join(workRoot, 'wallet-session-redirected'), { mode: 0o700 });
  symlinkSync(linked, join(workRoot, 'wallet-session-redirected', 'programs'));
  writeFileSync(join(workRoot, 'wallet-session-file'), '');
  removeStalePrograms(workRoot, join(workRoot, 'wallet-session-current'));
  assert.equal(existsSync(killed), false);
  assert.equal(existsSync(partial), false);
  assert.deepEqual(readdirSync(join(workRoot, 'wallet-session-killed')), ['journal'], 'the session itself is retained');
  assert.deepEqual(readdirSync(current).sort(), ['ozpb', 'ozpb-execution-runtime', 'stellar']);
  assert.deepEqual(readdirSync(other).sort(), ['notes.txt', 'ozpb']);
  assert.deepEqual(readdirSync(nested).sort(), ['ozpb', 'stellar']);
  assert.equal(readdirSync(unnamed).length, 3);
  assert.deepEqual(readdirSync(linked), ['ozpb']);
  assert.equal(lstatSync(join(workRoot, 'wallet-session-redirected', 'programs')).isSymbolicLink(), true);
});

test('copies whose recorded backend process still runs are kept; those of an ended process, or of none recorded, are removed', (t) => {
  const workRoot = root(t, 'wallet-programs-');
  const session = (name, pid) => {
    const programs = join(workRoot, name, 'programs');
    mkdirSync(programs, { recursive: true, mode: 0o700 });
    writeFileSync(join(programs, 'ozpb'), '#!/bin/sh\n', { mode: 0o500 });
    if (pid !== undefined) writeFileSync(join(workRoot, name, 'backend.pid'), pid, { mode: 0o600 });
    return name;
  };
  const ended = spawnSync(process.execPath, ['-e', '']).pid;
  const running = session('wallet-session-running', `${process.pid}\n`);
  const stopped = session('wallet-session-stopped', `${ended}\n`);
  const unrecorded = session('wallet-session-unrecorded');
  const unreadable = session('wallet-session-unreadable', 'not a process\n');
  removeStalePrograms(workRoot, join(workRoot, 'wallet-session-current'));
  assert.equal(copied(workRoot, running), true, 'a running backend keeps its copies');
  assert.equal(copied(workRoot, unreadable), true, 'a record that cannot be read keeps them');
  assert.equal(copied(workRoot, stopped), false);
  assert.equal(copied(workRoot, unrecorded), false);
});

test('a backend still finishing requests after it was told to stop keeps its copies when the next one starts', async (t) => {
  const base = root(t, 'wallet-programs-');
  const workRoot = join(base, 'work');
  const port = await freePort();
  const stopping = backend(t, base, { port });
  await until(() => /is listening/.test(stopping.output.stderr), 'the first backend to listen');
  const [first] = sessions(workRoot);
  const stalled = await stalledRequest(t, port);
  await new Promise((resolve) => setTimeout(resolve, 200));
  // Told to stop, it gives up the port at once (its launch URL goes first) and runs until the request ends.
  stopping.child.kill('SIGTERM');
  await until(() => !existsSync(join(stopping.directory, 'testnet.url')), 'the first backend to stop listening');
  const next = backend(t, base, { port });
  await until(() => /is listening/.test(next.output.stderr), 'the next backend to listen');
  assert.equal(stopping.child.exitCode, null, 'the first backend is still running');
  assert.equal(copied(workRoot, first), true, 'its copies are kept while it runs');
  stalled.destroy();
  assert.deepEqual(await stopping.exited, { code: 0, signal: null });
  assert.equal(copied(workRoot, first), false, 'it removes its own copies when it stops');
  next.child.kill('SIGTERM');
  assert.deepEqual(await next.exited, { code: 0, signal: null });
});

test('a backend that holds its port removes the program copies a killed backend left; one that cannot listen removes none', async (t) => {
  const base = root(t, 'wallet-programs-');
  const workRoot = join(base, 'work');
  const copies = (session) => copied(workRoot, session);
  // A backend killed while it runs leaves its session's copies.
  const killed = backend(t, base);
  await until(() => /is listening/.test(killed.output.stderr), 'the first backend to listen');
  const [first] = sessions(workRoot);
  assert.deepEqual(readdirSync(join(workRoot, first, 'programs')), ['ozpb']);
  assert.equal(readFileSync(join(workRoot, first, 'backend.pid'), 'utf8'), `${killed.child.pid}\n`);
  killed.child.kill('SIGKILL');
  await killed.exited;
  assert.equal(copies(first), true, 'a killed backend leaves its copies');
  // While the port is held, as it is while another backend of this work root runs, a starting backend
  // fails to listen and removes only its own copies.
  const held = createServer();
  await new Promise((resolve) => held.listen(0, '127.0.0.1', resolve));
  const refused = backend(t, base, { port: held.address().port });
  assert.equal((await refused.exited).code, 1);
  const [second] = sessions(workRoot).filter((name) => name !== first);
  assert.equal(copies(first), true, 'nothing of another session is removed by a backend that does not hold the port');
  assert.equal(copies(second), false);
  await new Promise((resolve) => held.close(resolve));
  // The next backend that holds the port removes what the killed one left, and keeps its own.
  const next = backend(t, base);
  await until(() => /is listening/.test(next.output.stderr), 'the next backend to listen');
  const [third] = sessions(workRoot).filter((name) => name !== first && name !== second);
  assert.equal(copies(first), false, 'the killed backend\'s copies are removed');
  assert.equal(copies(third), true);
  assert.deepEqual(readdirSync(join(workRoot, first)).sort(),
    ['backend.pid', 'journal', 'registry-roots.json', 'registry.signed.json', 'rpc-sources.json'], 'the session itself is retained');
  next.child.kill('SIGTERM');
  assert.deepEqual(await next.exited, { code: 0, signal: null });
  assert.equal(copies(third), false, 'a stopped backend removes its own copies');
});
