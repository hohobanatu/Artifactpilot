import fs from 'node:fs/promises';
import { constants, type Stats } from 'node:fs';
import path from 'node:path';
import { fail } from './errors.js';
import { sha256 } from './utils/crypto.js';
import { normalizeRelativePath } from './utils/paths.js';
import type { ArtifactKind, Subject } from './types.js';

export interface LoadedFile {
  subject: Subject;
  data: Uint8Array;
  absolutePath: string;
}

export function detectKind(filePath: string, data: Uint8Array): ArtifactKind {
  const lower = filePath.toLowerCase();
  const elf = data.byteLength >= 4 && data[0] === 0x7f && data[1] === 0x45 && data[2] === 0x4c && data[3] === 0x46;
  if (lower.endsWith('.deb')) return 'deb';
  if (lower.endsWith('.apk')) return 'apk';
  if (lower.endsWith('.exe') || (data.byteLength > 2 && data[0] === 0x4d && data[1] === 0x5a)) return 'exe';
  if (lower.endsWith('.appimage') || (elf && data.byteLength > 10 && data[8] === 0x41 && data[9] === 0x49)) return 'appimage';
  if (lower.endsWith('.zip') || (data.byteLength > 4 && data[0] === 0x50 && data[1] === 0x4b)) return 'zip';
  return 'unknown';
}

export async function readChangedSafe(filePath: string, maxBytes: number): Promise<{ data: Uint8Array; before: Stats; after: Stats }> {
  const handle = await fs.open(filePath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const before = await handle.stat();
    if (!before.isFile()) {
      fail('unsafe_subject', 'Subject must be a regular file or directory');
    }
    if (before.size > maxBytes) {
      fail('limit_exceeded', 'Subject exceeds the configured byte limit');
    }
    const data = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < data.byteLength) {
      const result = await handle.read(data, offset, data.byteLength - offset, offset);
      if (result.bytesRead === 0) {
        fail('truncated_input', 'Subject changed or ended during reading');
      }
      offset += result.bytesRead;
    }
    const after = await handle.stat();
    if (before.size !== after.size || before.ino !== after.ino || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) {
      fail('input_changed_mid_read', 'Subject changed while it was being read');
    }
    return { data, before, after };
  } finally {
    await handle.close();
  }
}

export async function loadFile(filePath: string, maxBytes = 256 * 1024 * 1024): Promise<LoadedFile> {
  const absolutePath = path.resolve(filePath);
  const link = await fs.lstat(absolutePath);
  if (link.isSymbolicLink() || (!link.isFile() && !link.isDirectory())) {
    fail('unsafe_subject', 'Subject must not be a link or special file');
  }
  if (link.isDirectory()) {
    fail('directory_subject', 'Directory subjects require the web adapter');
  }
  const { data } = await readChangedSafe(absolutePath, maxBytes);
  const kind = detectKind(filePath, data);
  const subject: Subject = {
    path: normalizeRelativePath(filePath),
    kind,
    bytes: data.byteLength,
    sha256: sha256(data),
  };
  return { subject, data, absolutePath };
}
