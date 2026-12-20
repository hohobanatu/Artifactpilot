import { inflateRawSync } from 'node:zlib';
import { ascii, ensureRange, safeNumber, u16, u32, u64 } from './bytes.js';
import { fail } from '../errors.js';
import { ensureDeadline } from './deadline.js';

export interface ZipEntry {
  name: string;
  nameBytes: Uint8Array;
  flags: number;
  method: number;
  crc32: number;
  compressedSize: number;
  uncompressedSize: number;
  localOffset: number;
  externalAttributes: number;
  diskStart: number;
  zip64: boolean;
  dataOffset: number;
  dataEnd: number;
}

export interface ZipInfo {
  entries: ZipEntry[];
  centralOffset: number;
  centralSize: number;
  eocdOffset: number;
  comment: string;
  zip64: boolean;
  offsetDelta: number;
  apkSigningBlock: boolean;
  multiDisk: boolean;
}

export interface ZipReadOptions {
  maxEntries?: number;
  maxOutputBytes?: number;
  deadline?: number;
}

function findEocd(buffer: Uint8Array): number {
  const start = Math.max(0, buffer.byteLength - 65557);
  for (let offset = buffer.byteLength - 22; offset >= start; offset -= 1) {
    if (u32(buffer, offset, true) === 0x06054b50) {
      const commentLength = u16(buffer, offset + 20, true);
      if (offset + 22 + commentLength === buffer.byteLength) {
        return offset;
      }
    }
  }
  return fail('not_zip', 'ZIP end of central directory was not found');
}

function zip64Values<T extends { uncompressedSize: number; compressedSize: number; localOffset: number; diskStart: number }>(buffer: Uint8Array, extra: Uint8Array, entry: T): T & { zip64: boolean } {
  let offset = 0;
  let zip64 = false;
  while (offset + 4 <= extra.byteLength) {
    const id = u16(extra, offset, true);
    const size = u16(extra, offset + 2, true);
    const start = offset + 4;
    ensureRange(extra, start, size, 'ZIP extra field');
    if (id === 0x0001) {
      zip64 = true;
      let cursor = start;
      const read = (): bigint => {
        const value = u64(extra, cursor, true);
        cursor += 8;
        return value;
      };
      if (entry.uncompressedSize === 0xffffffff) {
        entry.uncompressedSize = safeNumber(read(), 'ZIP64 uncompressed size');
      }
      if (entry.compressedSize === 0xffffffff) {
        entry.compressedSize = safeNumber(read(), 'ZIP64 compressed size');
      }
      if (entry.localOffset === 0xffffffff) {
        entry.localOffset = safeNumber(read(), 'ZIP64 local header offset');
      }
      if (entry.diskStart === 0xffff) {
        entry.diskStart = safeNumber(read(), 'ZIP64 disk number');
      }
    }
    offset = start + size;
  }
  return { ...entry, zip64 };
}

function parseCentralEntry(buffer: Uint8Array, offset: number): { entry: ZipEntry; next: number; nameBytes: Uint8Array } {
  ensureRange(buffer, offset, 46, 'ZIP central header');
  if (u32(buffer, offset, true) !== 0x02014b50) {
    fail('corrupt_input', 'ZIP central directory header is invalid');
  }
  const flags = u16(buffer, offset + 8, true);
  const method = u16(buffer, offset + 10, true);
  const crc32 = u32(buffer, offset + 16, true);
  const nameLength = u16(buffer, offset + 28, true);
  const extraLength = u16(buffer, offset + 30, true);
  const commentLength = u16(buffer, offset + 32, true);
  const total = 46 + nameLength + extraLength + commentLength;
  ensureRange(buffer, offset, total, 'ZIP central entry');
  const nameBytes = buffer.subarray(offset + 46, offset + 46 + nameLength);
  const extra = buffer.subarray(offset + 46 + nameLength, offset + 46 + nameLength + extraLength);
  const base = {
    name: new TextDecoder('utf-8', { fatal: false }).decode(nameBytes),
    nameBytes,
    flags,
    method,
    crc32,
    compressedSize: u32(buffer, offset + 20, true),
    uncompressedSize: u32(buffer, offset + 24, true),
    localOffset: u32(buffer, offset + 42, true),
    externalAttributes: u32(buffer, offset + 38, true),
    diskStart: u16(buffer, offset + 34, true),
    zip64: false,
    dataOffset: 0,
    dataEnd: 0,
  };
  const entry = zip64Values(buffer, extra, base);
  return { entry, next: offset + total, nameBytes };
}

function readZip64Directory(buffer: Uint8Array, eocdOffset: number): { centralSize: number; centralOffset: number; entries: number; zip64Offset: number } {
  const locator = eocdOffset - 20;
  ensureRange(buffer, locator, 20, 'ZIP64 locator');
  if (u32(buffer, locator, true) !== 0x07064b50) {
    fail('corrupt_input', 'ZIP64 locator is missing');
  }
  const zip64Offset = safeNumber(u64(buffer, locator + 8, true), 'ZIP64 directory offset');
  ensureRange(buffer, zip64Offset, 56, 'ZIP64 directory');
  if (u32(buffer, zip64Offset, true) !== 0x06064b50) {
    fail('corrupt_input', 'ZIP64 directory signature is invalid');
  }
  return {
    centralSize: safeNumber(u64(buffer, zip64Offset + 40, true), 'ZIP64 central size'),
    centralOffset: safeNumber(u64(buffer, zip64Offset + 48, true), 'ZIP64 central offset'),
    entries: safeNumber(u64(buffer, zip64Offset + 32, true), 'ZIP64 entry count'),
    zip64Offset,
  };
}

function detectApkSigningBlock(buffer: Uint8Array, centralOffset: number): boolean {
  if (centralOffset < 24) {
    return false;
  }
  const footer = centralOffset - 24;
  const magic = new TextDecoder('ascii').decode(buffer.subarray(footer + 8, footer + 24));
  return magic === 'APK Sig Block 42';
}

export function parseZip(buffer: Uint8Array, options: ZipReadOptions = {}): ZipInfo {
  const maxEntries = options.maxEntries ?? 4096;
  ensureDeadline(options.deadline);
  const eocdOffset = findEocd(buffer);
  const disk = u16(buffer, eocdOffset + 4, true);
  const centralDisk = u16(buffer, eocdOffset + 6, true);
  const entriesOnDisk = u16(buffer, eocdOffset + 8, true);
  let entriesTotal = u16(buffer, eocdOffset + 10, true);
  let centralSize = u32(buffer, eocdOffset + 12, true);
  let centralOffset = u32(buffer, eocdOffset + 16, true);
  const multiDisk = disk !== 0 || centralDisk !== 0 || entriesOnDisk !== entriesTotal;
  let zip64 = false;
  let zip64CentralOffset: number | undefined;
  if (entriesTotal === 0xffff || centralSize === 0xffffffff || centralOffset === 0xffffffff || disk === 0xffff || centralDisk === 0xffff) {
    const zip64Directory = readZip64Directory(buffer, eocdOffset);
    entriesTotal = zip64Directory.entries;
    centralSize = zip64Directory.centralSize;
    centralOffset = zip64Directory.centralOffset;
    zip64CentralOffset = zip64Directory.centralOffset;
    zip64 = true;
  }
  if (entriesTotal > maxEntries) {
    fail('limit_exceeded', 'ZIP entry count exceeds the configured limit');
  }
  const actualCentralOffset = zip64CentralOffset ?? (eocdOffset - centralSize);
  if (actualCentralOffset < 0) {
    fail('corrupt_input', 'ZIP central directory size is invalid');
  }
  const offsetDelta = zip64CentralOffset === undefined ? actualCentralOffset - centralOffset : 0;
  const entries: ZipEntry[] = [];
  let cursor = actualCentralOffset;
  for (let index = 0; index < entriesTotal; index += 1) {
    ensureDeadline(options.deadline);
    const parsed = parseCentralEntry(buffer, cursor);
    const entry = parsed.entry;
    entry.localOffset += offsetDelta;
    ensureRange(buffer, entry.localOffset, 30, 'ZIP local header');
    if (u32(buffer, entry.localOffset, true) !== 0x04034b50) {
      fail('corrupt_input', 'ZIP local header signature is invalid');
    }
    const localFlags = u16(buffer, entry.localOffset + 6, true);
    const localMethod = u16(buffer, entry.localOffset + 8, true);
    const localNameLength = u16(buffer, entry.localOffset + 26, true);
    const localExtraLength = u16(buffer, entry.localOffset + 28, true);
    if (localFlags !== entry.flags || localMethod !== entry.method) {
      fail('local_central_mismatch', 'ZIP local and central flags or methods differ');
    }
    const localName = buffer.subarray(entry.localOffset + 30, entry.localOffset + 30 + localNameLength);
    if (localNameLength !== entry.nameBytes.byteLength || !localName.every((byte, index) => byte === entry.nameBytes[index])) {
      fail('local_central_mismatch', 'ZIP local and central entry names differ');
    }
    entry.dataOffset = entry.localOffset + 30 + localNameLength + localExtraLength;
    entry.dataEnd = entry.dataOffset + entry.compressedSize;
    if (entry.dataEnd > actualCentralOffset) {
      fail('truncated_input', 'ZIP entry data overlaps the central directory');
    }
    entries.push(entry);
    cursor = parsed.next;
  }
  if (cursor > eocdOffset) {
    fail('corrupt_input', 'ZIP central directory exceeds its declared bounds');
  }
  const commentLength = u16(buffer, eocdOffset + 20, true);
  return {
    entries,
    centralOffset: actualCentralOffset,
    centralSize,
    eocdOffset,
    comment: new TextDecoder('utf-8', { fatal: false }).decode(buffer.subarray(eocdOffset + 22, eocdOffset + 22 + commentLength)),
    zip64,
    offsetDelta,
    apkSigningBlock: detectApkSigningBlock(buffer, actualCentralOffset),
    multiDisk,
  };
}

export function readZipEntry(buffer: Uint8Array, info: ZipInfo, entry: ZipEntry, maxOutputBytes: number): Uint8Array {
  if ((entry.flags & 1) !== 0) {
    fail('encrypted_entry', 'Encrypted ZIP entries require trusted decryption');
  }
  if (entry.method === 0) {
    if (entry.compressedSize !== entry.uncompressedSize) {
      fail('corrupt_input', 'Stored ZIP entry sizes differ');
    }
    ensureRange(buffer, entry.dataOffset, entry.compressedSize, 'ZIP stored entry');
    return buffer.subarray(entry.dataOffset, entry.dataEnd);
  }
  if (entry.method !== 8) {
    fail('unsupported_compression', `ZIP compression method ${entry.method} is not supported`);
  }
  ensureRange(buffer, entry.dataOffset, entry.compressedSize, 'ZIP deflated entry');
  const output = inflateRawSync(buffer.subarray(entry.dataOffset, entry.dataEnd), { maxOutputLength: maxOutputBytes + 1 });
  if (output.byteLength > maxOutputBytes || output.byteLength !== entry.uncompressedSize) {
    fail('size_mismatch', 'ZIP entry expanded size does not match its central header');
  }
  return output;
}

export function zipEntryKind(entry: ZipEntry): 'file' | 'directory' | 'symlink' | 'special' {
  if (entry.name.endsWith('/')) {
    return 'directory';
  }
  const unixType = (entry.externalAttributes >>> 16) & 0xf000;
  if (unixType === 0xa000) {
    return 'symlink';
  }
  if (unixType !== 0 && unixType !== 0x8000 && unixType !== 0x4000) {
    return 'special';
  }
  return 'file';
}

export function zipEntryText(entry: ZipEntry): string {
  return ascii(entry.nameBytes, 0, entry.nameBytes.byteLength);
}
