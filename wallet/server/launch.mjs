// The launch URL's hand-off from the wallet backend to the page server. The one-time session URL
// carries the browser bearer, so the backend command never prints it: it writes it to
// `<launch directory>/<network>.url`, and the page server prints it only while it holds both loopback
// addresses of localhost:3000 (src/policy-builder/client/loopback-guard.mjs, which imports this file
// as `#wallet-launch`). Writer and reader apply the same checks: the directory is this user's own with
// no group or other access, the file too, neither is a symbolic link, and no directory above them is
// writable by another user (`checkParents`). Errors name the path and never the file's content.
import { randomBytes } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readSync, renameSync, unlinkSync,
  writeSync } from 'node:fs';
import { userInfo } from 'node:os';
import { isAbsolute, join, normalize } from 'node:path';
import { checkParents } from './private-path.mjs';

/** A launch URL: the page's exact origin, the bearer in the fragment and the session's network. */
const LAUNCH_URL = /^http:\/\/localhost:3000\/policy-builder#session=[0-9a-f]{64}&network=(testnet|mainnet)$/;
const NETWORKS = new Set(['testnet', 'mainnet']);
const MAX_BYTES = 256;
const refuse = (detail) => { throw new Error(detail); };

/** The fixed launch directory: `.ozpb-wallet-launch` in this user's home, as the account database names it. */
export function launchDirectory() {
  return join(userInfo().homedir, '.ozpb-wallet-launch');
}

/** Refuses an entry that is a symbolic link, of the wrong kind, another user's, or open to its group or others. */
function privateEntry(stat, path, kind) {
  const name = `The launch ${kind} ${path}`;
  if (stat.isSymbolicLink()) refuse(`${name} is a symbolic link.`);
  if (kind === 'directory' ? !stat.isDirectory() : !stat.isFile()) refuse(`${name} is not a ${kind}.`);
  if (stat.uid !== process.getuid()) refuse(`${name} is not owned by you.`);
  if (stat.mode & 0o077) {
    refuse(`${name} can be read or written by other users (mode ${(stat.mode & 0o777).toString(8).padStart(4, '0')}); `
      + `it must be ${kind === 'directory' ? '0700' : '0600'}.`);
  }
  return stat;
}

/**
 * The directories above `directory`, refused by name if another user can write one; an error reading
 * one (ENOENT for a missing one) is thrown as it is.
 */
function trustedParents(directory) {
  if (typeof process.getuid !== 'function' || typeof directory !== 'string' || !isAbsolute(directory)
    || normalize(directory) !== directory) refuse('The launch directory must be an absolute, normalized path.');
  try { checkParents(directory); } catch (error) {
    if (typeof error?.directory !== 'string') throw error;
    refuse(`${error.message} Every directory above the launch directory must belong to you or root and deny group and other writes.`);
  }
}

/**
 * Writes `url` as the launch URL of `network`: into a new private temporary file, then renamed over the
 * previous one, so a reader sees the old URL or the new one, never part of one. Creates the directory
 * with mode 0700 when it is missing; refuses it otherwise unless it passes the checks above.
 */
export function writeLaunchUrl(directory, network, url) {
  if (!NETWORKS.has(network) || LAUNCH_URL.exec(url)?.[1] !== network) refuse(`Not a launch URL for ${network}.`);
  trustedParents(directory);
  try { mkdirSync(directory, { mode: 0o700 }); } catch (error) { if (error?.code !== 'EEXIST') throw error; }
  privateEntry(lstatSync(directory), directory, 'directory');
  const path = join(directory, `${network}.url`);
  const temporary = join(directory, `.${network}.url.${randomBytes(8).toString('hex')}`);
  const fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    const bytes = Buffer.from(url);
    for (let written = 0; written < bytes.length;) written += writeSync(fd, bytes, written, bytes.length - written);
    fsyncSync(fd);
    closeSync(fd);
    renameSync(temporary, path);
  } catch (error) {
    try { closeSync(fd); } catch { /* already closed */ }
    try { unlinkSync(temporary); } catch { /* already renamed or removed */ }
    throw error;
  }
  return path;
}

/**
 * The launch URL the backend left for `network`, or null while there is none. Throws, naming the path,
 * when the directory or the file is refused or does not hold a launch URL for that network.
 */
export function readLaunchUrl(directory, network) {
  if (!NETWORKS.has(network)) refuse(`Not a launch URL network: ${network}.`);
  try {
    trustedParents(directory);
    privateEntry(lstatSync(directory), directory, 'directory');
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
  const path = join(directory, `${network}.url`);
  let fd;
  try { fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); } catch (error) {
    if (error?.code === 'ENOENT') return null;
    if (error?.code === 'ELOOP') refuse(`The launch file ${path} is a symbolic link.`);
    throw error;
  }
  let text;
  try {
    // Checked on the open descriptor: what is read is what was checked.
    const stat = privateEntry(fstatSync(fd), path, 'file');
    if (stat.size > MAX_BYTES) refuse(`The launch file ${path} does not hold a launch URL for ${network}.`);
    const buffer = Buffer.alloc(MAX_BYTES + 1);
    let length = 0;
    for (let count; length < buffer.length && (count = readSync(fd, buffer, length, buffer.length - length, null)) > 0;) length += count;
    text = buffer.subarray(0, length).toString('utf8');
  } finally { closeSync(fd); }
  if (LAUNCH_URL.exec(text)?.[1] !== network) refuse(`The launch file ${path} does not hold a launch URL for ${network}.`);
  return text;
}

/** Removes the launch file of `network` only while it still holds `url`: a newer backend's URL stays. */
export function removeLaunchUrl(directory, network, url) {
  try {
    if (readLaunchUrl(directory, network) === url) unlinkSync(join(directory, `${network}.url`));
  } catch { /* nothing of this backend's is left to remove */ }
}
