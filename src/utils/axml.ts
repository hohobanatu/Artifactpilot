import { u16, u32 } from './bytes.js';
import { ensureDeadline } from './deadline.js';

export interface ManifestInfo {
  package?: string;
  versionCode?: string;
  versionName?: string;
  minSdkVersion?: string;
  targetSdkVersion?: string;
  permissions: string[];
  format: 'binary_xml' | 'text_xml';
}

function length8(data: Uint8Array, offset: number): { value: number; next: number } {
  const first = data[offset];
  if ((first & 0x80) !== 0) {
    return { value: ((first & 0x7f) << 8) | data[offset + 1], next: offset + 2 };
  }
  return { value: first, next: offset + 1 };
}

function length16(data: Uint8Array, offset: number, littleEndian: boolean): { value: number; next: number } {
  const first = u16(data, offset, littleEndian);
  if ((first & 0x8000) !== 0) {
    return { value: ((first & 0x7fff) << 16) | u16(data, offset + 2, littleEndian), next: offset + 4 };
  }
  return { value: first, next: offset + 2 };
}

function parseStringPool(data: Uint8Array, offset: number, headerSize: number, chunkSize: number, deadline?: number): string[] {
  const count = u32(data, offset + 8, true);
  const flags = u32(data, offset + 16, true);
  const stringsStart = u32(data, offset + 20, true);
  const utf8 = (flags & 0x00000100) !== 0;
  const offsetsStart = offset + headerSize;
  const strings: string[] = [];
  for (let index = 0; index < count; index += 1) {
    ensureDeadline(deadline);
    const relative = u32(data, offsetsStart + index * 4, true);
    const start = offset + stringsStart + relative;
    if (start >= offset + chunkSize) {
      continue;
    }
    if (utf8) {
      const utf16Length = length8(data, start);
      const byteLength = length8(data, utf16Length.next);
      const end = byteLength.next + byteLength.value;
      if (end <= offset + chunkSize && end <= data.byteLength) {
        strings.push(new TextDecoder('utf-8', { fatal: false }).decode(data.subarray(byteLength.next, end)));
      } else {
        strings.push('');
      }
      void utf16Length;
    } else {
      const length = length16(data, start, true);
      const end = length.next + length.value * 2;
      if (end <= offset + chunkSize && end <= data.byteLength) {
        strings.push(new TextDecoder('utf-16le', { fatal: false }).decode(data.subarray(length.next, end)));
      } else {
        strings.push('');
      }
    }
  }
  return strings;
}

function attributeValue(data: Uint8Array, offset: number, strings: string[]): string {
  const raw = u32(data, offset + 8, true);
  if (raw !== 0xffffffff) {
    return strings[raw] ?? '';
  }
  const type = data[offset + 15];
  const value = u32(data, offset + 16, true);
  if (type === 0x03) {
    return strings[value] ?? '';
  }
  if (type === 0x12) {
    return value === 0 ? 'false' : 'true';
  }
  if (type === 0x10 || type === 0x11) {
    return String(value);
  }
  return value === 0 ? '' : `#0x${value.toString(16)}`;
}

function parseBinaryXml(data: Uint8Array, deadline?: number): ManifestInfo {
  const result: ManifestInfo = { permissions: [], format: 'binary_xml' };
  const totalSize = u32(data, 4, true);
  let strings: string[] = [];
  let offset = u16(data, 2, true);
  while (offset + 8 <= Math.min(totalSize, data.byteLength)) {
    ensureDeadline(deadline);
    const type = u16(data, offset, true);
    const headerSize = u16(data, offset + 2, true);
    const chunkSize = u32(data, offset + 4, true);
    if (chunkSize < 8 || offset + chunkSize > data.byteLength) {
      break;
    }
    if (type === 0x0001) {
      strings = parseStringPool(data, offset, headerSize, chunkSize, deadline);
    } else if (type === 0x0102 && headerSize >= 16 && chunkSize >= 36) {
      const name = strings[u32(data, offset + 20, true)] ?? '';
      const attributeStart = u16(data, offset + 24, true);
      const attributeSize = u16(data, offset + 26, true);
      const attributeCount = u16(data, offset + 28, true);
      const attributesStart = offset + 16 + attributeStart;
      for (let index = 0; index < attributeCount; index += 1) {
        const attribute = attributesStart + index * attributeSize;
        if (attribute + 20 > offset + chunkSize || attributeSize < 20) {
          break;
        }
        const attributeName = strings[u32(data, attribute + 4, true)] ?? '';
        const value = attributeValue(data, attribute, strings);
        if (name === 'manifest') {
          if (attributeName === 'package') result.package = value;
          if (attributeName === 'versionCode') result.versionCode = value;
          if (attributeName === 'versionName') result.versionName = value;
        } else if (name === 'uses-sdk') {
          if (attributeName === 'minSdkVersion') result.minSdkVersion = value;
          if (attributeName === 'targetSdkVersion') result.targetSdkVersion = value;
        } else if (name === 'uses-permission' && attributeName === 'name') {
          result.permissions.push(value);
        }
      }
    }
    offset += chunkSize;
  }
  return result;
}

function parseTextXml(data: Uint8Array): ManifestInfo {
  const text = new TextDecoder('utf-8', { fatal: false }).decode(data);
  const result: ManifestInfo = { permissions: [], format: 'text_xml' };
  const manifest = /<manifest\b[^>]*>/.exec(text)?.[0] ?? '';
  const sdk = /<uses-sdk\b[^>]*>/.exec(text)?.[0] ?? '';
  const attribute = (source: string, name: string): string | undefined => new RegExp(`${name}\\s*=\\s*[\"']([^\"']*)[\"']`).exec(source)?.[1];
  result.package = attribute(manifest, 'package');
  result.versionCode = attribute(manifest, 'versionCode');
  result.versionName = attribute(manifest, 'versionName');
  result.minSdkVersion = attribute(sdk, 'minSdkVersion');
  result.targetSdkVersion = attribute(sdk, 'targetSdkVersion');
  for (const match of text.matchAll(/<uses-permission\b[^>]*>/g)) {
    const name = attribute(match[0], 'name');
    if (name) result.permissions.push(name);
  }
  return result;
}

export function parseManifest(data: Uint8Array, deadline?: number): ManifestInfo | null {
  ensureDeadline(deadline);
  if (data.byteLength >= 8 && u16(data, 0, true) === 0x0003) {
    return parseBinaryXml(data, deadline);
  }
  const text = new TextDecoder('utf-8', { fatal: false }).decode(data.subarray(0, Math.min(data.byteLength, 1024 * 1024)));
  if (/^\s*<manifest\b/.test(text)) {
    return parseTextXml(data);
  }
  return null;
}
