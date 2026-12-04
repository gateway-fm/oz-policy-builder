// The backend command (wallet/server/main.mjs), run as an operator runs it, for tests: a complete
// testnet operator configuration under a private temporary directory, and the operator's home
// beside it (backend-cli-preload.mjs).
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const MAIN = fileURLToPath(new URL('../../server/main.mjs', import.meta.url));
const PRELOAD = new URL('./backend-cli-preload.mjs', import.meta.url).href;

export function root(t, prefix = 'wallet-launch-') {
  const path = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  t.after(() => rmSync(path, { recursive: true, force: true }));
  return path;
}

/** The operator configuration under `base`, written once; every later backend under `base` shares its work root. */
function operator(base) {
  const path = join(base, 'operator.json');
  if (existsSync(path)) return path;
  const executable = join(base, 'ozpb');
  const workRoot = join(base, 'work');
  mkdirSync(workRoot, { mode: 0o700 });
  writeFileSync(executable, '#!/bin/sh\nexit 99\n', { mode: 0o700 });
  writeFileSync(join(base, 'registry.json'), '{"valid_until":9223372036854775807}', { mode: 0o600 });
  writeFileSync(join(base, 'roots.json'), '{}', { mode: 0o600 });
  writeFileSync(path, JSON.stringify({ executable, workRoot, rpcUrl: 'https://rpc.example/testnet',
    registrySnapshotPath: join(base, 'registry.json'), registryRootsPath: join(base, 'roots.json'), registryMinimumVersion: 6 }), { mode: 0o600 });
  return path;
}

/**
 * The backend command with its home under `base`. Its testnet listener takes a free port, or `port`
 * when given, in place of 4317.
 */
export function backend(t, base, { port } = {}) {
  const home = join(base, 'home');
  mkdirSync(home, { mode: 0o700, recursive: true });
  const child = spawn(process.execPath, ['--import', PRELOAD, MAIN, '--config', operator(base)],
    { env: { ...process.env, OZPB_TEST_HOME: home, ...(port ? { OZPB_TEST_PORT: String(port) } : {}) }, stdio: ['ignore', 'pipe', 'pipe'] });
  const output = { stdout: '', stderr: '' };
  child.stdout.on('data', (chunk) => { output.stdout += chunk; });
  child.stderr.on('data', (chunk) => { output.stderr += chunk; });
  const exited = new Promise((resolve) => child.once('exit', (code, signal) => resolve({ code, signal })));
  t.after(() => child.kill('SIGKILL'));
  return { child, output, exited, directory: join(home, '.ozpb-wallet-launch'), workRoot: join(base, 'work') };
}

export async function until(condition, what, ms = 20_000) {
  const deadline = Date.now() + ms;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}
