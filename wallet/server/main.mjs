import { randomBytes } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { syncParent } from './durability.mjs';
import { loadWalletConfig, snapshotWalletPrograms } from './config.mjs';
import { createWalletServer } from './http.mjs';
import { launchDirectory, removeLaunchUrl, writeLaunchUrl } from './launch.mjs';
import { WalletNetwork, earlierAuthorizationExpiry, journaledSpend } from './network.mjs';
import { AgentHandoff } from './agent-handoff.mjs';
import { DelegateCapabilities } from './native-execution.mjs';
import { WalletSession } from './session.mjs';
import { createSessionRoot, WalletToolchain } from './toolchain.mjs';

// WebAuthn requires a domain RP ID: Chrome refuses registration on 127.0.0.1.
// Listeners still bind only the IPv4 loopback interface.
const ORIGIN = 'http://localhost:3000';
const BACKEND_HOST = '127.0.0.1';
/**
 * The backend's loopback port per network. The Vite development server proxies only to the testnet
 * port; only `vite preview`, serving a production build, proxies to the mainnet one, so a mainnet
 * session cannot be reached from the development server.
 */
export const BACKEND_PORTS = Object.freeze({ testnet: 4317, mainnet: 4318 });

/**
 * The operator-facing reason the RPC endpoint cannot serve this session, or null: it must serve the
 * configured network at protocol 30. One read-only `getNetwork`; nothing is signed or sent.
 */
export async function networkPreflight(network) {
  try { await network.assertNetwork(); return null; } catch (error) {
    if (error?.reason === 'protocol_unsupported') {
      return `The RPC endpoint reports protocol ${error.protocolVersion ?? 'unknown'} for ${network.profile.name}; this wallet runs on `
        + `protocol 30 only.`;
    }
    if (error?.reason === 'network_mismatch') {
      return `The RPC endpoint does not serve ${network.profile.name}, the network this session was configured for (operator \`network\`).`;
    }
    return `The RPC endpoint did not answer getNetwork; check the operator \`rpcUrl\`.`;
  }
}

/** The program copies `snapshotWalletPrograms` (config.mjs) makes in a session's `programs` directory. */
const PROGRAM_COPIES = Object.freeze(['ozpb', 'stellar', 'ozpb-execution-runtime']);
/** The file in each session directory recording its backend's process ID, written before the copies. */
const BACKEND_PID = 'backend.pid';

/**
 * Whether the backend recorded in `session` may still run: its process exists, or its record cannot be
 * read. A session without a record, which holds no copies a recording backend made, counts as stopped.
 */
function backendMayRun(session, own) {
  const path = join(session, BACKEND_PID);
  let text;
  try {
    const stat = lstatSync(path);
    if (!stat.isFile() || !own(stat) || stat.size > 16) return true;
    text = readFileSync(path, 'utf8');
  } catch (error) { return error?.code !== 'ENOENT'; }
  const pid = /^([1-9][0-9]{0,9})\n$/.exec(text)?.[1];
  if (!pid) return true;
  try { process.kill(Number(pid), 0); return true; } catch (error) { return error?.code !== 'ESRCH'; }
}

/**
 * Removes program copies left in this work root's other sessions by backends that were killed before
 * they could remove their own. Call it only while this backend holds its network's port: a work root
 * serves one network, whose backends all listen on that port, so every other backend of this work
 * root has stopped or been told to stop. One told to stop may still be finishing its requests, so the
 * copies of a session whose recorded backend process still runs are kept. Only a `programs` directory
 * of this user's, in a session directory of this user's, holding nothing but those copies as regular
 * files, is removed; links are never followed, and anything else is left as it is. The sessions
 * themselves are retained. Never fails: what it cannot read or remove is left for a later start.
 */
export function removeStalePrograms(workRoot, currentSession) {
  const own = (stat) => stat.uid === process.getuid();
  let names;
  try { names = readdirSync(workRoot); } catch { return; }
  for (const name of names) {
    const session = join(workRoot, name);
    if (!name.startsWith('wallet-session-') || session === currentSession) continue;
    try {
      const programs = join(session, 'programs');
      const outer = lstatSync(session);
      const inner = lstatSync(programs);
      if (!outer.isDirectory() || !own(outer) || !inner.isDirectory() || !own(inner)) continue;
      if (backendMayRun(session, own)) continue;
      const entries = readdirSync(programs);
      if (!entries.every((entry) => PROGRAM_COPIES.includes(entry) && lstatSync(join(programs, entry)).isFile())) continue;
      for (const entry of entries) unlinkSync(join(programs, entry));
      rmdirSync(programs);
    } catch { /* missing or changed meanwhile: left for a later start */ }
  }
}

/**
 * Assemble trusted local components without invoking any network method or executable. The network
 * is chosen once, by the operator configuration, and recorded first in the session journal.
 */
export async function createWalletRuntime(configPath, { actionsFactory } = {}) {
  const operator = loadWalletConfig(configPath);
  const root = createSessionRoot(operator.workRoot, operator.network);
  const programs = join(root, 'programs');
  const cleanup = () => rmSync(programs, { recursive: true, force: true });
  try {
    writeFileSync(join(root, BACKEND_PID), `${process.pid}\n`, { flag: 'wx', mode: 0o600 });
    const config = snapshotWalletPrograms(operator, programs);
    const runtime = await assembleRuntime(config, root, actionsFactory);
    runtime.server.once('close', cleanup);
    return { ...runtime, cleanup, removeStalePrograms: () => removeStalePrograms(operator.workRoot, root) };
  } catch (error) {
    cleanup();
    throw error;
  }
}

async function assembleRuntime(config, root, actionsFactory) {
  const secret = randomBytes(32).toString('hex');
  const session = new WalletSession({ origin: ORIGIN, host: 'localhost:3000', secret });
  const toolchain = new WalletToolchain(config, root);
  const journalRoot = join(toolchain.sessionRoot, 'journal');
  mkdirSync(journalRoot, { mode: 0o700 });
  syncParent(journalRoot);
  // Operator-funded, the spend cap counts what earlier sessions in this (network-bound) work root sent.
  const spentStroops = config.feePayer.operator ? journaledSpend(config.workRoot, config.network, config.fees) : '0';
  const network = new WalletNetwork({ rpcUrl: config.rpcUrl, journalRoot, network: config.network, feePayer: config.feePayer, fees: config.fees,
    spentStroops });
  const createActions = actionsFactory ?? (await import('./actions.mjs')).createWalletActions;
  const native = config.nativeExecutable ? Object.freeze({ executable: config.nativeExecutable }) : null;
  const live = config.liveHelper ? Object.freeze({ helper: config.liveHelper }) : null;
  const handoff = new AgentHandoff({ network: config.network });
  // Disposable automation keys with the disposable fee payer; operator-funded, only the operator's delegate key, if any.
  const delegates = new DelegateCapabilities(config.network, { random: !config.feePayer.operator,
    key: config.delegateKey ? config.delegateKey.keypair() : null });
  const priorAuthorizationExpiry = (account) => earlierAuthorizationExpiry(config.workRoot, toolchain.sessionRoot, config.network, account);
  const actions = createActions({ session, toolchain, network, native, live, handoff, delegates, priorAuthorizationExpiry,
    pinnedWasmDir: config.pinnedWasmDir });
  const server = createWalletServer({ session, actions, handoff });
  return { server, network: config.network, preflight: () => networkPreflight(network),
    launchUrl: `${ORIGIN}/policy-builder#session=${secret}&network=${config.network.name}` };
}

export async function startWallet(configPath) {
  const runtime = await createWalletRuntime(configPath);
  const refused = await runtime.preflight();
  if (refused) { runtime.cleanup(); throw Object.assign(new Error('wallet startup refused'), { startup: refused }); }
  await new Promise((resolve, reject) => {
    const failed = (error) => { runtime.cleanup(); reject(error); };
    runtime.server.once('error', failed);
    runtime.server.listen(BACKEND_PORTS[runtime.network.name], BACKEND_HOST, () => {
      runtime.server.off('error', failed);
      resolve();
    });
  });
  // Holding the port, this is the only backend running from this work root.
  runtime.removeStalePrograms();
  return runtime;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (process.argv.length !== 4 || process.argv[2] !== '--config') throw new Error();
    const { server, network, launchUrl } = await startWallet(process.argv[3]);
    // The launch URL carries the browser bearer, so it is never printed here: the page server prints it
    // while it holds both loopback addresses of localhost:3000 (launch.mjs, loopback-guard.mjs).
    const directory = launchDirectory();
    try { writeLaunchUrl(directory, network.name, launchUrl); } catch (error) {
      server.close();
      throw Object.assign(new Error('launch URL refused'), { startup: `The session URL cannot be left for the page server. ${error.message}` });
    }
    process.stderr.write(`The ${network.name} wallet backend is listening. Its session URL appears in the page server's terminal `
      + `(${network.name === 'mainnet' ? 'vite preview of the mainnet build' : 'the Vite development server'}), not here.\n`);
    // The URL goes when the backend is told to stop, not when its last request ends: a page server
    // must not print it for a session that is ending.
    const stop = () => { removeLaunchUrl(directory, network.name, launchUrl); server.close(); };
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
    server.on('close', () => {
      removeLaunchUrl(directory, network.name, launchUrl);
      process.off('SIGINT', stop);
      process.off('SIGTERM', stop);
    });
    server.on('error', () => {
      process.stderr.write('Wallet listener failed; inspect retained local state before restarting.\n');
      server.close();
      process.exitCode = 1;
    });
  } catch (error) {
    process.stderr.write(`${typeof error?.startup === 'string' ? error.startup
      : 'Wallet startup refused. Check the operator configuration and local ports.'}\n`);
    process.exitCode = 1;
  }
}
