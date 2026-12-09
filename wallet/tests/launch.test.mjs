// The backend's one-time session URL carries the browser bearer. The backend command never prints
// it: it leaves it in a private launch directory for the page server, which prints it only while
// it holds both loopback addresses of localhost:3000 (loopback-guard.test.mjs). Writer and reader
// refuse a directory or file another user could read, write or replace.
import assert from 'node:assert/strict';
import { chmodSync, existsSync, linkSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync,
  writeFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { launchDirectory, readLaunchUrl, removeLaunchUrl, writeLaunchUrl } from '../server/launch.mjs';
import { backend, freePort, root, stalledRequest, until } from './fixtures/backend-command.mjs';

const url = (network = 'testnet', fill = 'a') => `http://localhost:3000/policy-builder#session=${fill.repeat(64)}&network=${network}`;

test('the backend command never prints its session URL: it leaves it in the private launch directory', async (t) => {
  const run = backend(t, root(t));
  const file = join(run.directory, 'testnet.url');
  let exitedEarly = false;
  run.exited.then(() => { exitedEarly = true; });
  await until(() => existsSync(file) || /session=/.test(run.output.stdout + run.output.stderr) || exitedEarly, 'the backend to start');
  assert.doesNotMatch(run.output.stdout + run.output.stderr, /session=/, 'the backend printed its session URL');
  assert.equal(run.output.stdout, '', 'nothing on standard output');
  const launch = readFileSync(file, 'utf8');
  assert.match(launch, /^http:\/\/localhost:3000\/policy-builder#session=[0-9a-f]{64}&network=testnet$/);
  const bearer = launch.slice(launch.indexOf('=') + 1, launch.indexOf('&'));
  assert.equal(statSync(run.directory).mode & 0o777, 0o700);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  // The operator is told where the URL appears, and the bearer appears nowhere in the backend's output.
  await until(() => /page server/.test(run.output.stderr), 'the operator message');
  assert.equal((run.output.stdout + run.output.stderr).includes(bearer), false);
  // A clean stop removes the backend's own launch file.
  run.child.kill('SIGTERM');
  assert.deepEqual(await run.exited, { code: 0, signal: null });
  assert.equal(existsSync(file), false, 'the stopped backend removed its launch URL');
  assert.equal((run.output.stdout + run.output.stderr).includes(bearer), false);
});

test('a backend told to stop removes its launch URL at once, while it still finishes a request', async (t) => {
  const port = await freePort();
  const run = backend(t, root(t), { port });
  const file = join(run.directory, 'testnet.url');
  await until(() => existsSync(file) && /is listening/.test(run.output.stderr), 'the backend to start');
  const stalled = await stalledRequest(t, port);
  await new Promise((resolve) => setTimeout(resolve, 200));
  run.child.kill('SIGTERM');
  await until(() => !existsSync(file), 'the launch URL to be removed', 3000);
  assert.equal(run.child.exitCode, null, 'the backend is still finishing the request');
  stalled.destroy();
  assert.deepEqual(await run.exited, { code: 0, signal: null });
});

test('a backend told to stop gives a connection 10 s to deliver its request, then exits', async (t) => {
  // What a local process with no credential can leave open: no bytes, part of the headers, or the
  // headers and the first byte of a 1000-byte body.
  const shapes = { 'no bytes': () => '', 'part of the headers': (port) => `POST /agent/connect HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n`,
    'the headers and the first byte of the body': () => undefined };
  const runs = await Promise.all(Object.entries(shapes).map(async ([shape, bytes]) => {
    const port = await freePort();
    const run = backend(t, root(t), { port });
    await until(() => /is listening/.test(run.output.stderr), 'the backend to start');
    const connected = Date.now();
    await stalledRequest(t, port, bytes(port));
    run.child.kill('SIGTERM');
    const exited = await Promise.race([run.exited, new Promise((resolve) => setTimeout(() => resolve(null), 13_000))]);
    return { shape, exited, after: Date.now() - connected };
  }));
  assert.deepEqual(runs.filter((run) => run.exited === null).map((run) => run.shape), [], 'still running 13 s after the connection opened');
  for (const run of runs) {
    assert.deepEqual(run.exited, { code: 0, signal: null }, run.shape);
    assert.ok(run.after >= 9_500, `${run.shape}: exited ${run.after} ms after the connection opened, before its 10 s`);
  }
});

test('a stopping backend leaves a newer launch URL in place', async (t) => {
  const run = backend(t, root(t));
  const file = join(run.directory, 'testnet.url');
  await until(() => existsSync(file), 'the launch file');
  writeLaunchUrl(run.directory, 'testnet', url('testnet', 'b'));
  run.child.kill('SIGTERM');
  assert.deepEqual(await run.exited, { code: 0, signal: null });
  assert.equal(readFileSync(file, 'utf8'), url('testnet', 'b'));
});

test('the launch URL is written 0600 into a 0700 directory and read back only for its network', (t) => {
  const directory = join(root(t), 'launch');
  assert.equal(readLaunchUrl(directory, 'testnet'), null, 'no directory yet: no URL');
  writeLaunchUrl(directory, 'testnet', url());
  assert.equal(statSync(directory).mode & 0o777, 0o700);
  assert.equal(statSync(join(directory, 'testnet.url')).mode & 0o777, 0o600);
  assert.equal(readLaunchUrl(directory, 'testnet'), url());
  assert.equal(readLaunchUrl(directory, 'mainnet'), null);
  // A newer URL replaces the file in one rename; nothing else is left beside it.
  writeLaunchUrl(directory, 'testnet', url('testnet', 'c'));
  assert.equal(readLaunchUrl(directory, 'testnet'), url('testnet', 'c'));
  assert.deepEqual(readdirSync(directory), ['testnet.url']);
  // Only a launch URL for that network is written or read.
  for (const [network, value] of [['testnet', url('mainnet')], ['mainnet', 'http://localhost:3000/policy-builder'], ['pubnet', url()],
    ['testnet', `${url()}\n`], ['testnet', url().replace('localhost', '127.0.0.1')]]) {
    assert.throws(() => writeLaunchUrl(directory, network, value), /launch URL/);
  }
  writeFileSync(join(directory, 'mainnet.url'), url('testnet'), { mode: 0o600 });
  assert.throws(() => readLaunchUrl(directory, 'mainnet'), /does not hold a launch URL for mainnet/);
  removeLaunchUrl(directory, 'testnet', url());
  assert.equal(readLaunchUrl(directory, 'testnet'), url('testnet', 'c'), 'another backend\'s URL stays');
  removeLaunchUrl(directory, 'testnet', url('testnet', 'c'));
  assert.equal(readLaunchUrl(directory, 'testnet'), null);
  assert.match(launchDirectory(), /\/\.ozpb-wallet-launch$/);
});

test('a launch directory or file another user could read, write or replace is refused by writer and reader', async (t) => {
  const base = root(t);
  const both = (directory, pattern) => {
    assert.throws(() => writeLaunchUrl(directory, 'testnet', url()), pattern, `write ${directory}`);
    assert.throws(() => readLaunchUrl(directory, 'testnet'), pattern, `read ${directory}`);
  };
  // Group or other access to the directory.
  for (const mode of [0o750, 0o705, 0o770]) {
    const directory = join(base, `open-${mode.toString(8)}`);
    mkdirSync(directory, { mode: 0o700 });
    chmodSync(directory, mode);
    both(directory, new RegExp(`launch directory ${directory} can be read or written by other users`));
  }
  // The directory is a symbolic link, even to a private directory.
  const target = join(base, 'target');
  mkdirSync(target, { mode: 0o700 });
  symlinkSync(target, join(base, 'linked'));
  both(join(base, 'linked'), /launch directory .*linked is a symbolic link/);
  // A directory owned by another user (root's own), and one under a directory others can write.
  if (process.getuid() !== 0) both('/usr', /launch directory \/usr is not owned by you/);
  const shared = join(base, 'shared');
  mkdirSync(shared, { mode: 0o700 });
  chmodSync(shared, 0o777);
  both(join(shared, 'launch'), (error) => error.message === `The directory ${shared} above ${join(shared, 'launch')} can be written by its `
    + 'group or by other users (mode 0777). Every directory above the launch directory must belong to you or root and deny group and other writes.');
  // The file: group or other access, a symbolic link, or another user's file.
  const directory = join(base, 'launch');
  writeLaunchUrl(directory, 'testnet', url());
  const file = join(directory, 'testnet.url');
  for (const mode of [0o640, 0o604, 0o660]) {
    chmodSync(file, mode);
    assert.throws(() => readLaunchUrl(directory, 'testnet'), /launch file .* can be read or written by other users/);
  }
  rmSync(file);
  writeFileSync(join(base, 'elsewhere'), url(), { mode: 0o600 });
  symlinkSync(join(base, 'elsewhere'), file);
  assert.throws(() => readLaunchUrl(directory, 'testnet'), /launch file .* is a symbolic link/);
  rmSync(file);
  let foreign = false;
  try { linkSync('/etc/hosts', file); foreign = lstatSync(file).uid !== process.getuid(); } catch { /* protected hard links */ }
  if (foreign) assert.throws(() => readLaunchUrl(directory, 'testnet'), /launch file .* is not owned by you/);
  else t.diagnostic('this host refuses a hard link to another user\'s file; the foreign-owned file case is not exercised');
});
