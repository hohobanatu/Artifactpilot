import { ascii, octal } from './bytes.js';
import { fail } from '../errors.js';
import { ensureDeadline } from './deadline.js';

export interface TarEntry {
  name: string;
  size: number;
  type: string;
  linkName: string;
  data: Uint8Array;
}

function paxPath(data: Uint8Array): string | undefined {
  const text = new TextDecoder('utf-8', { fatal: false }).decode(data);
  const match = /(?:^|\n)\d+ path=([^\n]*)/.exec(text);
  return match?.[1];
}

export function parseTar(buffer: Uint8Array, maxEntries = 4096, maxFileBytes = 64 * 1024 * 1024, deadline?: number): TarEntry[] {
  const entries: TarEntry[] = [];
  let offset = 0;
  let pendingLongName: string | undefined;
  let pendingPaxPath: string | undefined;
  while (offset + 512 <= buffer.byteLength) {
    ensureDeadline(deadline);
    const header = buffer.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) {
      break;
    }
    if (ascii(header, 257, 6).replace(/\0/g, '') !== 'ustar' && ascii(header, 257, 6) !== 'ustar ') {
      fail('corrupt_input', 'Tar header magic is invalid');
    }
    const rawName = ascii(header, 0, 100);
    const prefix = ascii(header, 345, 155);
    const baseName = prefix.length > 0 ? `${prefix}/${rawName}` : rawName;
    const size = octal(header, 124, 12);
    const type = ascii(header, 156, 1) || '0';
    const linkName = ascii(header, 157, 100);
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    if (!Number.isSafeInteger(size) || size < 0 || dataEnd > buffer.byteLength) {
      fail('truncated_input', 'Tar member data is truncated');
    }
    const data = buffer.subarray(dataStart, dataEnd);
    offset = dataStart + Math.ceil(size / 512) * 512;
    if (type === 'L') {
      pendingLongName = new TextDecoder('utf-8').decode(data).replace(/\0.*$/s, '').replace(/\n$/, '');
      continue;
    }
    if (type === 'x' || type === 'g') {
      const path = paxPath(data);
      if (type === 'x' && path) {
        pendingPaxPath = path;
      }
      continue;
    }
    const name = pendingPaxPath ?? pendingLongName ?? baseName;
    pendingLongName = undefined;
    pendingPaxPath = undefined;
    if (type === '0' || type === '\0') {
      if (size > maxFileBytes) {
        fail('limit_exceeded', 'Tar member exceeds the per-file inspection limit');
      }
    }
    entries.push({ name, size, type, linkName, data });
    if (entries.length > maxEntries) {
      fail('limit_exceeded', 'Tar entry count exceeds the configured limit');
    }
  }
  return entries;
}
