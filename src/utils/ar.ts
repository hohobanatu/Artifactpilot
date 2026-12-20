import { ascii, ensureRange, u64 } from './bytes.js';
import { fail } from '../errors.js';
import { ensureDeadline } from './deadline.js';

export interface ArEntry {
  name: string;
  data: Uint8Array;
}

export function parseAr(buffer: Uint8Array, maxEntries = 64, deadline?: number): ArEntry[] {
  const magic = new TextDecoder('ascii').decode(buffer.subarray(0, 8));
  if (magic !== '!<arch>\n') {
    fail('not_ar', 'DEB subject does not have an ar magic header');
  }
  const entries: ArEntry[] = [];
  const longNames: string[] = [];
  let offset = 8;
  while (offset < buffer.byteLength) {
    ensureDeadline(deadline);
    if (offset + 60 > buffer.byteLength) {
      fail('truncated_input', 'DEB ar header is truncated');
    }
    const rawName = ascii(buffer, offset, 16).trim();
    const sizeText = ascii(buffer, offset + 48, 10).trim();
    if (!/^[0-9]+$/.test(sizeText) || buffer[offset + 58] !== 0x60 || buffer[offset + 59] !== 0x0a) {
      fail('corrupt_input', 'DEB ar member header is invalid');
    }
    const size = Number(sizeText);
    const dataStart = offset + 60;
    ensureRange(buffer, dataStart, size, 'DEB ar member');
    const data = buffer.subarray(dataStart, dataStart + size);
    let name = rawName.replace(/\/$/, '');
    if (rawName === '//') {
      longNames.length = 0;
      const text = new TextDecoder('utf-8').decode(data);
      longNames.push(...text.split('\n').filter(Boolean).map((line) => line.replace(/\/$/, '')));
    } else if (rawName.startsWith('/')) {
      const index = Number(rawName.slice(1));
      name = longNames[index] ?? fail('corrupt_input', 'DEB ar long name reference is invalid');
    } else if (rawName.startsWith('#1/')) {
      const nameLength = Number(rawName.slice(3));
      if (!Number.isSafeInteger(nameLength) || nameLength > data.byteLength) {
        fail('corrupt_input', 'DEB ar BSD name length is invalid');
      }
      name = new TextDecoder('utf-8').decode(data.subarray(0, nameLength));
    }
    if (name !== '//' && !rawName.startsWith('/')) {
      entries.push({ name, data: rawName.startsWith('#1/') ? data.subarray(Number(rawName.slice(3))) : data });
    }
    if (entries.length > maxEntries) {
      fail('limit_exceeded', 'DEB ar member count exceeds the configured limit');
    }
    offset = dataStart + size + (size % 2);
  }
  return entries;
}

export function arMember(entries: ArEntry[], prefix: string): ArEntry | undefined {
  return entries.find((entry) => entry.name === prefix || entry.name.startsWith(`${prefix}.`));
}

export function parseArSize(buffer: Uint8Array, offset: number): number {
  ensureRange(buffer, offset, 8, 'ar size');
  return Number(u64(buffer, offset, true));
}
