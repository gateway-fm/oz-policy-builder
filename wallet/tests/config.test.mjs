import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, unlinkSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { Keypair, StrKey } from '@stellar/stellar-sdk';
import { loadWalletConfig, snapshotWalletPrograms } from '../server/config.mjs';
import { createWalletRuntime } from '../server/main.mjs';
import { WALLET_NETWORKS } from '../shared/networks.mjs';

function fixture(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'wallet-config-')));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const executable = join(root, 'ozpb');
  const workRoot = join(root, 'work');
  const registrySnapshotPath = join(root, 'registry.json');
  const registryRootsPath = join(root, 'roots.json');
  mkdirSync(workRoot, { mode: 0o700 });
  writeFileSync(executable, '#!/bin/sh\nexit 99\n', { mode: 0o700 });
  writeFileSync(registrySnapshotPath, '{"valid_until":9223372036854775807}', { mode: 0o600 });
  writeFileSync(registryRootsPath, '{}', { mode: 0o600 });
  const value = { executable, workRoot, rpcUrl: 'https://rpc.example/testnet',
    registrySnapshotPath, registryRootsPath, registryMinimumVersion: 6 };
  const path = join(root, 'operator.json');
  const save = (data = value) => writeFileSync(path, JSON.stringify(data), { mode: 0o600 });
  save();
  return { root, path, value, save };
}

test('operator configuration retains exact registry bytes and has a closed build environment', (t) => {
  const { path, value, save } = fixture(t);
  save({ ...value, stellarBinary: value.executable, buildJobs: 2, buildTimeoutSecs: 300,
    buildCacheDir: value.workRoot });
  const config = loadWalletConfig(path);
  assert.equal(config.registrySnapshot, '{"valid_until":9223372036854775807}');
  assert.equal(config.registryRoots, '{}');
  assert.equal(config.registryMinimumVersion, 6);
  assert.deepEqual(config.buildEnvironment, { CARGO_NET_OFFLINE: 'true',
    OZPB_STELLAR_BINARY: value.executable, OZPB_BUILD_CACHE_DIR: value.workRoot,
    OZPB_BUILD_JOBS: '2', OZPB_BUILD_TIMEOUT_SECS: '300' });
  assert.equal(Object.isFrozen(config.buildEnvironment), true);
});

test('a configured program must have protected ancestors even when its own mode is private', (t) => {
  const { root, path, value, save } = fixture(t);
  const shared = join(root, 'shared');
  mkdirSync(shared);
  chmodSync(shared, 0o777);
  const nested = join(shared, 'bin');
  mkdirSync(nested, { mode: 0o700 });
  const program = join(nested, 'program');
  writeFileSync(program, '', { mode: 0o700 });
  for (const field of ['executable', 'stellarBinary', 'nativeExecutable']) {
    save({ ...value, [field]: program });
    assert.throws(() => loadWalletConfig(path), (error) => error.startup
      === `The directory ${shared} above ${program} can be written by its group or by other users (mode 0777). ${REMEDY}`);
  }
  chmodSync(shared, 0o700);
  assert.equal(loadWalletConfig(path).nativeExecutable, program);
});

const REMEDY = 'Name a canonical path below directories that belong to you or root and deny group and other writes: for a shared '
  + 'package-manager directory, a private copy under your home directory.';

test('a refused path names the directory or link that refused it, and the private copy that fixes it', (t) => {
  const { root, path, value, save } = fixture(t);
  // As a package manager's group-writable prefix (Homebrew's is 0775): a program, a key file and the work root below it.
  const shared = join(root, 'prefix');
  mkdirSync(shared, { mode: 0o700 });
  chmodSync(shared, 0o775);
  const program = join(shared, 'stellar');
  writeFileSync(program, '', { mode: 0o700 });
  const key = join(shared, 'payer.key');
  writeFileSync(key, `${Keypair.random().secret()}\n`, { mode: 0o600 });
  const work = join(shared, 'work');
  mkdirSync(work, { mode: 0o700 });
  for (const [change, refused] of [[{ stellarBinary: program }, program], [{ feePayerKeyPath: key }, key], [{ workRoot: work }, work]]) {
    save({ ...value, ...change });
    assert.throws(() => loadWalletConfig(path), (error) => error.message === 'wallet path refused' && error.startup
      === `The directory ${shared} above ${refused} can be written by its group or by other users (mode 0775). ${REMEDY}`, refused);
  }
  // As the package manager's `bin` entry: a link to the installed program.
  const link = join(root, 'stellar-link');
  symlinkSync(value.executable, link);
  save({ ...value, stellarBinary: link });
  assert.throws(() => loadWalletConfig(path), (error) => error.startup
    === `${link} is not a canonical path: it resolves to ${value.executable}. ${REMEDY}`);
});

test('a session keeps the verified bytes of all configured programs across an operator upgrade', (t) => {
  const { root, path, value, save } = fixture(t);
  save({ ...value, nativeExecutable: value.executable, stellarBinary: value.executable });
  const checked = snapshotWalletPrograms(loadWalletConfig(path), join(root, 'programs'));
  const original = readFileSync(value.executable);
  writeFileSync(value.executable, '#!/bin/sh\nexit 0\n');
  for (const program of [checked.executable, checked.buildEnvironment.OZPB_STELLAR_BINARY, checked.nativeExecutable]) {
    assert.deepEqual(readFileSync(program), original);
    assert.equal(statSync(program).mode & 0o777, 0o500);
  }
});

test('native execution is unavailable unless the operator configures one canonical executable', (t) => {
  const { path, value, save } = fixture(t);
  assert.equal(loadWalletConfig(path).nativeExecutable, null);
  save({ ...value, nativeExecutable: value.executable });
  assert.equal(loadWalletConfig(path).nativeExecutable, value.executable);
});

test('the live layer is unavailable unless the operator names the deployed helper contract', (t) => {
  const { path, value, save } = fixture(t);
  assert.equal(loadWalletConfig(path).liveHelper, null);
  const helper = 'CC4KNOAXRNRQNQKZ4ZOH65W6TTK4DN7FYJIB6VI7KQ6ZOCKFQFVS556V';
  save({ ...value, liveHelper: helper });
  assert.equal(loadWalletConfig(path).liveHelper, helper);
  for (const invalid of ['GAW4W7HJNIYRVGT2XWMIKFTG7NVJP2UNMF3C7NT5SVTP7WSSFOZHF244', helper.toLowerCase(), null, 7]) {
    save({ ...value, liveHelper: invalid });
    assert.throws(() => loadWalletConfig(path), /invalid wallet operator configuration/);
  }
});

for (const invalid of ['unknown field', 'environment', 'http rpc', 'rpc secret', 'relative executable',
  'symlink executable', 'non-executable', 'shared workspace', 'oversized config', 'oversized registry', 'jobs', 'timeout',
  'relative native executable', 'symlink native executable', 'non-executable native', 'null native executable']) {
  test(`operator configuration refuses ${invalid}`, (t) => {
    const { root, path, value, save } = fixture(t);
    if (invalid === 'unknown field') value.listen = '0.0.0.0';
    if (invalid === 'environment') value.buildEnvironment = { NODE_OPTIONS: '--require /tmp/inject' };
    if (invalid === 'http rpc') value.rpcUrl = 'http://rpc.example/';
    if (invalid === 'rpc secret') value.rpcUrl = 'https://secret@rpc.example/';
    if (invalid === 'relative executable') value.executable = './ozpb';
    if (invalid === 'symlink executable') {
      symlinkSync(value.executable, join(root, 'link'));
      value.executable = join(root, 'link');
    }
    if (invalid === 'non-executable') chmodSync(value.executable, 0o600);
    if (invalid === 'relative native executable') value.nativeExecutable = './ozpb-execution-runtime';
    if (invalid === 'symlink native executable') {
      symlinkSync(value.executable, join(root, 'native-link'));
      value.nativeExecutable = join(root, 'native-link');
    }
    if (invalid === 'non-executable native') {
      writeFileSync(join(root, 'native'), '', { mode: 0o600 });
      value.nativeExecutable = join(root, 'native');
    }
    if (invalid === 'null native executable') value.nativeExecutable = null;
    if (invalid === 'shared workspace') chmodSync(value.workRoot, 0o755);
    if (invalid === 'jobs') value.buildJobs = 0;
    if (invalid === 'timeout') value.buildTimeoutSecs = 901;
    if (invalid === 'oversized registry') writeFileSync(value.registrySnapshotPath, ' '.repeat(2 * 1024 * 1024 + 1));
    save();
    if (invalid === 'oversized config') writeFileSync(path, ' '.repeat(16 * 1024 + 1));
    if (invalid.startsWith('symlink')) assert.throws(() => loadWalletConfig(path), (error) => /is not a canonical path/.test(error.startup));
    else assert.throws(() => loadWalletConfig(path), /^Error: invalid wallet operator configuration$/);
  });
}

test('launcher creates private retained state without startup network writes or invoking tools', async (t) => {
  const { path } = fixture(t);
  const originalFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => { calls++; throw new Error('unexpected network call'); };
  t.after(() => { globalThis.fetch = originalFetch; });
  let captured;
  const runtime = await createWalletRuntime(path, {
    actionsFactory: (parts) => { captured = parts; return { status: async () => ({ network: 'testnet' }) }; },
  });
  assert.equal(calls, 0);
  assert.equal(runtime.server.listening, false);
  assert.match(runtime.launchUrl, /^http:\/\/localhost:3000\/policy-builder#session=[a-f0-9]{64}&network=testnet$/);
  assert.equal(statSync(captured.toolchain.sessionRoot).mode & 0o777, 0o700);
  assert.equal(statSync(join(captured.toolchain.sessionRoot, 'journal')).mode & 0o777, 0o700);
  assert.equal(readFileSync(join(captured.toolchain.sessionRoot, 'registry.signed.json'), 'utf8'),
    '{"valid_until":9223372036854775807}');
  assert.ok(captured.network.payerAddress.startsWith('G'));
  assert.equal(captured.native, null, 'no native worker unless the operator configures one');
  assert.equal(captured.session.authenticate({ host: 'localhost:3000', origin: 'http://localhost:3000',
    authorization: `Bearer ${/^#session=([0-9a-f]{64})&network=testnet$/.exec(new URL(runtime.launchUrl).hash)[1]}` }), true);
  assert.throws(() => captured.session.authenticate({ host: '127.0.0.1:3000', origin: 'http://127.0.0.1:3000',
    authorization: `Bearer ${new URL(runtime.launchUrl).hash.slice('#session='.length)}` }), /unauthorized/);
});

test('a restarted wallet recovers earlier signing expiries for the same account and refuses a damaged journal', async (t) => {
  const { path } = fixture(t);
  const start = async () => {
    let parts;
    await createWalletRuntime(path, { actionsFactory: (value) => { parts = value; return {}; } });
    return parts;
  };
  const account = StrKey.encodeContract(Buffer.alloc(32, 7));
  const other = StrKey.encodeContract(Buffer.alloc(32, 8));
  const first = await start();
  first.network.recordLiveObligation({ signatureExpirationLedger: 210, snapshot: { account } });
  first.network.recordInstallObligation({ signatureExpirationLedger: 220, snapshot: { account } });
  assert.equal(first.priorAuthorizationExpiry(account), 0);

  const restarted = await start();
  assert.equal(restarted.priorAuthorizationExpiry(account), 220);
  assert.equal(restarted.priorAuthorizationExpiry(other), 0);
  // Legacy testnet sessions already stored the obligations but had no per-session binding.
  unlinkSync(join(first.toolchain.sessionRoot, 'journal', '0000.session.json'));
  assert.equal(restarted.priorAuthorizationExpiry(account), 220);
  writeFileSync(join(first.toolchain.sessionRoot, 'journal', '0003.install-release.json'), '{');
  assert.throws(() => restarted.priorAuthorizationExpiry(account), { reason: 'replay_journal_unavailable' });
});
