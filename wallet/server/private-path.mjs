// Which local paths another OS user cannot replace. Shared by the operator configuration
// (config.mjs) and the launch URL's hand-off to the page server (launch.mjs), which the page server
// reads too, so it imports nothing beyond Node.
import { lstatSync } from 'node:fs';
import { dirname } from 'node:path';

/**
 * Walks from the root down to the directory holding `path`. Each must be a directory owned by root or
 * this user that its group and other users cannot write, unless it is root-owned and sticky. Once a
 * directory is trusted, another OS user cannot replace its owned child; a root-owned sticky directory
 * protects an owned child on Unix. A refusal names the first directory that fails and why, and
 * carries it as `directory`; an error reading a directory is thrown as it is.
 */
export function checkParents(path) {
  const parents = [];
  for (let child = path, parent = dirname(child); parent !== child; child = parent, parent = dirname(child)) parents.unshift(parent);
  for (const parent of parents) {
    const stat = lstatSync(parent);
    const refuse = (why) => { throw Object.assign(new Error(`The directory ${parent} above ${path} ${why}.`), { directory: parent }); };
    if (stat.isSymbolicLink()) refuse('is a symbolic link');
    if (!stat.isDirectory()) refuse('is not a directory');
    if (![0, process.getuid()].includes(stat.uid)) refuse(`belongs to another user (uid ${stat.uid})`);
    if ((stat.mode & 0o022) && !(stat.uid === 0 && (stat.mode & 0o1000))) {
      refuse(`can be written by its group or by other users (mode ${(stat.mode & 0o7777).toString(8).padStart(4, '0')})`);
    }
  }
}
