import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { link, lstat, mkdir, open, readdir, realpath, rename, stat, unlink } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { InputError, MAX_BYTES, parseMessage, scan } from './detector.js';

class OversizedInput extends InputError {
  constructor(info) {
    super('Message exceeds 64 KiB');
    this.fingerprint = info.size + ':' + info.mtimeNs;
  }
}

const sameFile = (first, second) => first.dev === second.dev && first.ino === second.ino;

export async function readInput(path, inboxFile = false) {
  const entry = await lstat(path, { bigint: true });
  if (!entry.isFile() || (inboxFile && entry.nlink !== 1n)) {
    throw new InputError('Expected a regular file without links');
  }
  const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) |
    (constants.O_NONBLOCK ?? 0));
  try {
    const info = await handle.stat({ bigint: true });
    if (!info.isFile() || !sameFile(entry, info) || (inboxFile && info.nlink !== 1n)) {
      throw new InputError('The input file was replaced while opening it');
    }
    if (info.size > MAX_BYTES) throw new OversizedInput(info);
    const buffer = Buffer.alloc(MAX_BYTES + 1);
    let size = 0;
    while (size < buffer.length) {
      const { bytesRead } = await handle.read(buffer, size, buffer.length - size, size);
      if (!bytesRead) break;
      size += bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    if (info.size !== after.size || info.mtimeNs !== after.mtimeNs ||
        info.ctimeNs !== after.ctimeNs || BigInt(size) !== info.size) {
      throw new InputError('The input file changed while reading it');
    }
    return buffer.subarray(0, size);
  } finally {
    await handle.close();
  }
}

export async function writeAtomic(path, value, createOnly = false) {
  const temporary = join(dirname(path), '.' + basename(path) + '.' + randomUUID() + '.tmp');
  const handle = await open(temporary, 'wx', 0o600);
  try {
    try {
      await handle.writeFile(JSON.stringify(value, null, 2) + '\n');
      await handle.sync();
    } finally {
      await handle.close();
    }
    if (createOnly) {
      try {
        await link(temporary, path);
      } catch (error) {
        if (error.code === 'EEXIST') return false;
        throw error;
      }
    } else {
      await rename(temporary, path);
    }
    return true;
  } finally {
    await unlink(temporary).catch(error => {
      if (error.code !== 'ENOENT') throw error;
    });
  }
}

export async function processInbox(inbox, results, model) {
  await mkdir(inbox, { recursive: true, mode: 0o700 });
  await mkdir(results, { recursive: true, mode: 0o700 });
  const [inboxPath, resultsPath] = await Promise.all([realpath(inbox), realpath(results)]);
  const [inboxInfo, resultsInfo] = await Promise.all([
    stat(inboxPath, { bigint: true }), stat(resultsPath, { bigint: true }),
  ]);
  if (inboxPath === resultsPath || (inboxInfo.ino !== 0n && sameFile(inboxInfo, resultsInfo))) {
    throw new Error('Inbox and results must be different directories');
  }

  let written = 0;
  let skipped = 0;
  let unreadable = 0;
  for (const entry of await readdir(inboxPath, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.json') || entry.name.startsWith('.')) continue;
    const path = join(inboxPath, entry.name);
    let bytes, problem;
    try {
      bytes = await readInput(path, true);
    } catch (error) {
      if (error.code === 'ENOENT') continue;
      if (!(error instanceof OversizedInput)) {
        if (!(error instanceof InputError) &&
            !['EACCES', 'EPERM', 'ELOOP', 'EISDIR', 'EBUSY', 'ESTALE'].includes(error.code)) {
          throw error;
        }
        unreadable++;
        continue;
      }
      problem = error;
    }
    const hash = createHash('sha256');
    if (problem) hash.update('\0oversize\0');
    const id = hash.update(entry.name + '\0').update(problem?.fingerprint ?? bytes).digest('hex');
    const destination = join(resultsPath, id + '.json');
    try {
      const existing = await lstat(destination);
      if (!existing.isFile()) throw new Error('A receipt path is occupied by a non-regular file');
      skipped++;
      continue;
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    let receipt;
    try {
      if (problem) throw problem;
      const result = scan(parseMessage(bytes), model);
      const route = { phishing: 'security-review', review: 'manual-review', low_risk: 'routine' };
      receipt = { status: 'scanned', route: route[result.verdict], result };
    } catch (error) {
      if (!(error instanceof InputError)) throw error;
      receipt = { status: 'invalid', route: 'input-error', error: error.message };
    }
    const created = await writeAtomic(destination, { id, source: entry.name, ...receipt }, true);
    if (created) written++;
    else skipped++;
  }
  return { written, skipped, ...(unreadable ? { unreadable } : {}) };
}

