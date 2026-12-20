import { fail } from '../errors.js';

export function ensureRange(buffer: Uint8Array, offset: number, length: number, label: string): void {
  if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(length) || offset < 0 || length < 0 || offset + length > buffer.byteLength) {
    fail('truncated_input', `${label} is outside the available bytes`);
  }
}

export function ascii(buffer: Uint8Array, offset: number, length: number): string {
  ensureRange(buffer, offset, length, 'ASCII field');
  let end = offset;
  while (end < offset + length && buffer[end] !== 0) {
    end += 1;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(buffer.subarray(offset, end)).replace(/\0.*$/s, '');
}

export function u16(buffer: Uint8Array, offset: number, littleEndian = true): number {
  ensureRange(buffer, offset, 2, '16-bit field');
  const view = new DataView(buffer.buffer, buffer.byteOffset + offset, 2);
  return view.getUint16(0, littleEndian);
}

export function u32(buffer: Uint8Array, offset: number, littleEndian = true): number {
  ensureRange(buffer, offset, 4, '32-bit field');
  const view = new DataView(buffer.buffer, buffer.byteOffset + offset, 4);
  return view.getUint32(0, littleEndian);
}

export function u64(buffer: Uint8Array, offset: number, littleEndian = true): bigint {
  ensureRange(buffer, offset, 8, '64-bit field');
  const view = new DataView(buffer.buffer, buffer.byteOffset + offset, 8);
  return view.getBigUint64(0, littleEndian);
}

export function safeNumber(value: bigint, label: string): number {
  if (value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) {
    fail('unsupported_format', `${label} exceeds the supported size range`);
  }
  return Number(value);
}

export function octal(buffer: Uint8Array, offset: number, length: number): number {
  const text = ascii(buffer, offset, length).trim();
  if (text.length === 0) {
    return 0;
  }
  if (!/^[0-7]+$/.test(text)) {
    fail('corrupt_input', 'Tar header contains an invalid numeric field');
  }
  return Number.parseInt(text, 8);
}

export function concatBytes(chunks: Uint8Array[]): Uint8Array {
  const length = chunks.reduce((total, chunk) => total + chunk.byteLength, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

export function includesBytes(buffer: Uint8Array, needle: Uint8Array, start = 0, end = buffer.byteLength): number {
  const limit = Math.min(end, buffer.byteLength) - needle.byteLength;
  outer: for (let index = Math.max(0, start); index <= limit; index += 1) {
    for (let inner = 0; inner < needle.byteLength; inner += 1) {
      if (buffer[index + inner] !== needle[inner]) {
        continue outer;
      }
    }
    return index;
  }
  return -1;
}
