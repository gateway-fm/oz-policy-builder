// Which local paths another OS user cannot replace. Shared by the operator configuration
// (config.mjs) and the launch URL's hand-off to the page server (launch.mjs), which the page server
// reads too, so it imports nothing beyond Node.
import { lstatSync } from 'node:fs';
import { dirname } from 'node:path';

/**
 * Walks from the root down to the directory holding `path`. Each must be a directory owned by root or
 * this user that its group and other users cannot write, unless it is root-owned and sticky. Once a
 * directory is trusted, another OS user cannot replace its owned child; a root-owned sticky directory
 * protects an owned child on Unix.
 */
export function checkParents(path) {
  const parent = dirname(path);
  if (parent === path) return;
  checkParents(parent);
  const stat = lstatSync(parent);
  if (!stat.isDirectory() || ![0, process.getuid()].includes(stat.uid)) throw new Error('path refused');
  if ((stat.mode & 0o022) && !(stat.uid === 0 && (stat.mode & 0o1000))) throw new Error('path refused');
}
