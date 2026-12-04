// The backend's one-time session URL carries the browser bearer. The backend command never prints
// it: it leaves it in a private launch directory for the page server, which prints it only while
// it holds both loopback addresses of localhost:3000 (loopback-guard.test.mjs). Writer and reader
// refuse a directory or file another user could read, write or replace.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync,
  symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { launchDirectory, readLaunchUrl, removeLaunchUrl, writeLaunchUrl } from '../server/launch.mjs';

const MAIN = fileURLToPath(new URL('../server/main.mjs', import.meta.url));
const PRELOAD = new URL('./fixtures/backend-cli-preload.mjs', import.meta.url).href;
const url = (network = 'testnet', fill = 'a') => `http://localhost:3000/policy-builder#session=${fill.repeat(64)}&network=${network}`;

function root(t) {
  const path = realpathSync(mkdtempSync(join(tmpdir(), 'wallet-launch-')));
  t.after(() => rmSync(path, { recursive: true, force: true }));
  return path;
}

/** A complete testnet operator configuration under `base`, as the backend command takes it. */
function operator(base) {
  const executable = join(base, 'ozpb');
  const workRoot = join(base, 'work');
  mkdirSync(workRoot, { mode: 0o700 });
  writeFileSync(executable, '#!/bin/sh\nexit 99\n', { mode: 0o700 });
  writeFileSync(join(base, 'registry.json'), '{"valid_until":9223372036854775807}', { mode: 0o600 });
  writeFileSync(join(base, 'roots.json'), '{}', { mode: 0o600 });
  const path = join(base, 'operator.json');
  writeFileSync(path, JSON.stringify({ executable, workRoot, rpcUrl: 'https://rpc.example/testnet',
    registrySnapshotPath: join(base, 'registry.json'), registryRootsPath: join(base, 'roots.json'), registryMinimumVersion: 6 }), { mode: 0o600 });
  return path;
}

/** The backend command, run as an operator runs it, with its home under `base` (fixtures/backend-cli-preload.mjs). */
function backend(t, base) {
  const home = join(base, 'home');
  mkdirSync(home, { mode: 0o700 });
  const child = spawn(process.execPath, ['--import', PRELOAD, MAIN, '--config', operator(base)],
    { env: { ...process.env, OZPB_TEST_HOME: home }, stdio: ['ignore', 'pipe', 'pipe'] });
  const output = { stdout: '', stderr: '' };
  child.stdout.on('data', (chunk) => { output.stdout += chunk; });
  child.stderr.on('data', (chunk) => { output.stderr += chunk; });
  const exited = new Promise((resolve) => child.once('exit', (code, signal) => resolve({ code, signal })));
  t.after(() => child.kill('SIGKILL'));
  return { child, output, exited, directory: join(home, '.ozpb-wallet-launch') };
}

async function until(condition, what, ms = 20_000) {
  const deadline = Date.now() + ms;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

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
