import { closeSync, constants, fsyncSync, openSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

/** Persist the directory entry naming a newly created file or directory. */
export function syncParent(path) {
  const fd = openSync(dirname(path), constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

/** A journal entry must survive a restart before any dependent signature or submission leaves. */
export function writeDurableEntry(path, body) {
  writeFileSync(path, body, { mode: 0o600, flag: 'wx', flush: true });
  syncParent(path);
}
