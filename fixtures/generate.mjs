import fs from 'node:fs/promises';
import path from 'node:path';
import zlib from 'node:zlib';
import { pathToFileURL } from 'node:url';

const crcTable = new Uint32Array(256);
for (let index = 0; index < 256; index += 1) {
  let value = index;
  for (let bit = 0; bit < 8; bit += 1) value = (value & 1) ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
  crcTable[index] = value >>> 0;
}

function crc32(data) {
  let crc = 0xffffffff;
  for (const byte of data) crc = crcTable[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function octal(value, length) {
  return value.toString(8).padStart(length - 1, '0') + '\0';
}

function tar(entries) {
  const chunks = [];
  for (const entry of entries) {
    const data = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data ?? '');
    const header = Buffer.alloc(512);
    header.write(entry.name, 0, 100, 'utf8');
    header.write(octal(entry.mode ?? 0o644, 8), 100, 8, 'ascii');
    header.write(octal(0, 8), 108, 8, 'ascii');
    header.write(octal(0, 8), 116, 8, 'ascii');
    header.write(octal(data.length, 12), 124, 12, 'ascii');
    header.write(octal(0, 12), 136, 12, 'ascii');
    header.write('        ', 148, 8, 'ascii');
    header.write(entry.type ?? '0', 156, 1, 'ascii');
    header.write(entry.linkName ?? '', 157, 100, 'utf8');
    header.write('ustar\0', 257, 6, 'ascii');
    header.write('00', 263, 2, 'ascii');
    let checksum = 0;
    for (const byte of header) checksum += byte;
    header.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
    chunks.push(header, data, Buffer.alloc(Math.ceil(data.length / 512) * 512 - data.length));
  }
  chunks.push(Buffer.alloc(1024));
  return Buffer.concat(chunks);
}

function ar(entries) {
  const chunks = [Buffer.from('!<arch>\n')];
  for (const entry of entries) {
    const data = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data);
    const header = Buffer.alloc(60, 0x20);
    header.write(entry.name.padEnd(16).slice(0, 16), 0, 16, 'ascii');
    header.write('0'.padEnd(12), 16, 12, 'ascii');
    header.write('0'.padEnd(6), 28, 6, 'ascii');
    header.write('0'.padEnd(6), 34, 6, 'ascii');
    header.write('100644'.padEnd(8), 40, 8, 'ascii');
    header.write(String(data.length).padEnd(10), 48, 10, 'ascii');
    header.write('`\n', 58, 2, 'ascii');
    chunks.push(header, data);
    if (data.length % 2) chunks.push(Buffer.from('\n'));
  }
  return Buffer.concat(chunks);
}

function elf64() {
  const header = Buffer.alloc(64);
  header.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  header.writeUInt16LE(2, 16);
  header.writeUInt16LE(62, 18);
  header.writeUInt32LE(1, 20);
  header.writeBigUInt64LE(64n, 40);
  header.writeUInt16LE(64, 52);
  header.writeUInt16LE(64, 58);
  header.writeUInt16LE(3, 60);
  header.writeUInt16LE(1, 62);
  const sections = Buffer.alloc(3 * 64);
  const names = Buffer.from('\0.shstrtab\0.dynstr\0');
  const dynstr = Buffer.from('\0GLIBC_2.35\0');
  const namesOffset = 64 + sections.length;
  const dynstrOffset = namesOffset + names.length;
  const writeSection = (index, name, type, offset, size) => {
    const base = index * 64;
    sections.writeUInt32LE(name, base);
    sections.writeUInt32LE(type, base + 4);
    sections.writeBigUInt64LE(BigInt(offset), base + 24);
    sections.writeBigUInt64LE(BigInt(size), base + 32);
    sections.writeBigUInt64LE(1n, base + 48);
  };
  writeSection(1, 1, 3, namesOffset, names.length);
  writeSection(2, 11, 3, dynstrOffset, dynstr.length);
  return Buffer.concat([header, sections, names, dynstr]);
}

function deb({ unsafe = false, missingControl = false, corrupt = false, xz = false } = {}) {
  const controlText = 'Package: synthetic-hello\nVersion: 1.0.0\nArchitecture: amd64\nDepends: libc6 (>= 2.35), libexample\nMaintainer: Synthetic <synthetic@example.invalid>\nDescription: Synthetic fixture\n';
  const controlEntries = [{ name: './control', data: controlText }, { name: './postinst', data: '#!/bin/sh\nexit 0\n' }];
  const dataEntries = [{ name: './usr/bin/hello', data: elf64(), mode: 0o755 }, { name: './usr/share/doc/hello/copyright', data: 'Synthetic copyright\n' }];
  if (unsafe) dataEntries.push({ name: '../escape', data: 'bad' });
  const controlTar = tar(controlEntries);
  const dataTar = tar(dataEntries);
  const control = xz ? Buffer.concat([Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]), controlTar]) : corrupt ? Buffer.from([0x1f, 0x8b, 1, 2, 3]) : zlib.gzipSync(controlTar);
  const data = xz ? Buffer.concat([Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]), dataTar]) : corrupt ? Buffer.from([0x1f, 0x8b, 1, 2, 3]) : zlib.gzipSync(dataTar);
  const entries = [{ name: 'debian-binary', data: '2.0\n' }];
  if (!missingControl) entries.push({ name: 'control.tar.gz', data: control });
  entries.push({ name: 'data.tar.gz', data });
  return ar(entries);
}

function zip(entries) {
  const localChunks = [];
  const centralChunks = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, 'utf8');
    const data = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data ?? '');
    const method = entry.method ?? 0;
    const compressed = method === 8 ? zlib.deflateRawSync(data) : data;
    const flags = entry.flags ?? 0x800;
    const crc = entry.crcOverride ?? crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(flags, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(entry.externalAttributes ?? 0, 38);
    central.writeUInt32LE(offset, 42);
    localChunks.push(local, name, compressed);
    centralChunks.push(central, name);
    offset += local.length + name.length + compressed.length;
  }
  const central = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(central.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localChunks, central, eocd]);
}

function zip64() {
  const name = Buffer.from('zip64.txt');
  const data = Buffer.from('zip64 synthetic');
  const crc = crc32(data);
  const localExtra = Buffer.alloc(20);
  localExtra.writeUInt16LE(0x0001, 0);
  localExtra.writeUInt16LE(16, 2);
  localExtra.writeBigUInt64LE(BigInt(data.length), 4);
  localExtra.writeBigUInt64LE(BigInt(data.length), 12);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(0x800, 6);
  local.writeUInt32LE(crc, 14);
  local.writeUInt32LE(0xffffffff, 18);
  local.writeUInt32LE(0xffffffff, 22);
  local.writeUInt16LE(name.length, 26);
  local.writeUInt16LE(localExtra.length, 28);
  const centralExtra = Buffer.alloc(28);
  centralExtra.writeUInt16LE(0x0001, 0);
  centralExtra.writeUInt16LE(24, 2);
  centralExtra.writeBigUInt64LE(BigInt(data.length), 4);
  centralExtra.writeBigUInt64LE(BigInt(data.length), 12);
  centralExtra.writeBigUInt64LE(0n, 20);
  const centralOffset = local.length + name.length + localExtra.length + data.length;
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(20, 4);
  central.writeUInt16LE(20, 6);
  central.writeUInt16LE(0x800, 8);
  central.writeUInt32LE(crc, 16);
  central.writeUInt32LE(0xffffffff, 20);
  central.writeUInt32LE(0xffffffff, 24);
  central.writeUInt16LE(name.length, 28);
  central.writeUInt16LE(centralExtra.length, 30);
  central.writeUInt32LE(0xffffffff, 42);
  const centralSize = central.length + name.length + centralExtra.length;
  const zip64Offset = centralOffset + centralSize;
  const zip64End = Buffer.alloc(56);
  zip64End.writeUInt32LE(0x06064b50, 0);
  zip64End.writeBigUInt64LE(44n, 4);
  zip64End.writeUInt16LE(20, 12);
  zip64End.writeUInt16LE(20, 14);
  zip64End.writeBigUInt64LE(1n, 24);
  zip64End.writeBigUInt64LE(1n, 32);
  zip64End.writeBigUInt64LE(BigInt(centralSize), 40);
  zip64End.writeBigUInt64LE(BigInt(centralOffset), 48);
  const locator = Buffer.alloc(20);
  locator.writeUInt32LE(0x07064b50, 0);
  locator.writeBigUInt64LE(BigInt(zip64Offset), 8);
  locator.writeUInt32LE(1, 16);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0xffff, 8);
  eocd.writeUInt16LE(0xffff, 10);
  eocd.writeUInt32LE(0xffffffff, 12);
  eocd.writeUInt32LE(0xffffffff, 16);
  return Buffer.concat([local, name, localExtra, data, central, name, centralExtra, zip64End, locator, eocd]);
}

function binaryManifest() {
  const strings = ['manifest', 'package', 'ro.example.binary', 'versionCode', '1', 'versionName', '1.0', 'uses-sdk', 'minSdkVersion', '23', 'targetSdkVersion', '34'];
  const offsets = [];
  const encoded = [];
  let cursor = 0;
  for (const value of strings) {
    const bytes = Buffer.from(value, 'utf8');
    const header = Buffer.from([value.length, bytes.length]);
    const data = Buffer.concat([header, bytes, Buffer.from([0])]);
    offsets.push(cursor);
    encoded.push(data);
    cursor += data.length;
  }
  const stringsStart = 28 + strings.length * 4;
  const pool = Buffer.alloc(stringsStart + cursor);
  pool.writeUInt16LE(0x0001, 0);
  pool.writeUInt16LE(28, 2);
  pool.writeUInt32LE(pool.length, 4);
  pool.writeUInt32LE(strings.length, 8);
  pool.writeUInt32LE(0, 12);
  pool.writeUInt32LE(0x100, 16);
  pool.writeUInt32LE(stringsStart, 20);
  pool.writeUInt32LE(0, 24);
  offsets.forEach((offset, index) => pool.writeUInt32LE(offset, 28 + index * 4));
  let dataOffset = stringsStart;
  for (const data of encoded) {
    data.copy(pool, dataOffset);
    dataOffset += data.length;
  }
  const index = (value) => strings.indexOf(value);
  const start = (name, attributes) => {
    const chunk = Buffer.alloc(36 + attributes.length * 20);
    chunk.writeUInt16LE(0x0102, 0);
    chunk.writeUInt16LE(16, 2);
    chunk.writeUInt32LE(chunk.length, 4);
    chunk.writeUInt32LE(0, 8);
    chunk.writeUInt32LE(0xffffffff, 12);
    chunk.writeUInt32LE(0xffffffff, 16);
    chunk.writeUInt32LE(index(name), 20);
    chunk.writeUInt16LE(20, 24);
    chunk.writeUInt16LE(20, 26);
    chunk.writeUInt16LE(attributes.length, 28);
    attributes.forEach(([attribute, value], attributeIndex) => {
      const base = 36 + attributeIndex * 20;
      chunk.writeUInt32LE(0xffffffff, base);
      chunk.writeUInt32LE(index(attribute), base + 4);
      chunk.writeUInt32LE(index(value), base + 8);
      chunk.writeUInt16LE(8, base + 12);
      chunk.writeUInt8(0, base + 14);
      chunk.writeUInt8(0x03, base + 15);
      chunk.writeUInt32LE(index(value), base + 16);
    });
    return chunk;
  };
  const end = (name) => {
    const chunk = Buffer.alloc(24);
    chunk.writeUInt16LE(0x0103, 0);
    chunk.writeUInt16LE(16, 2);
    chunk.writeUInt32LE(24, 4);
    chunk.writeUInt32LE(0xffffffff, 12);
    chunk.writeUInt32LE(0xffffffff, 16);
    chunk.writeUInt32LE(index(name), 20);
    return chunk;
  };
  const chunks = [pool, start('manifest', [['package', 'ro.example.binary'], ['versionCode', '1'], ['versionName', '1.0']]), start('uses-sdk', [['minSdkVersion', '23'], ['targetSdkVersion', '34']]), end('uses-sdk'), end('manifest')];
  const header = Buffer.alloc(8);
  header.writeUInt16LE(0x0003, 0);
  header.writeUInt16LE(8, 2);
  header.writeUInt32LE(8 + chunks.reduce((total, chunk) => total + chunk.length, 0), 4);
  return Buffer.concat([header, ...chunks]);
}

function apk({ unsafe = false, duplicate = false, collision = false, corrupt = false, encrypted = false, unsupported = false, signed = false, binary = false } = {}) {
  const manifest = binary ? binaryManifest() : '<manifest package="ro.example.synthetic" versionCode="1" versionName="1.0"><uses-sdk minSdkVersion="23" targetSdkVersion="34"/><uses-permission android:name="android.permission.INTERNET"/></manifest>';
  const entries = [
    { name: 'AndroidManifest.xml', data: manifest },
    { name: 'classes.dex', data: Buffer.from('synthetic dex') },
    { name: 'lib/arm64-v8a/libapp.so', data: elf64() },
  ];
  if (signed) entries.push({ name: 'META-INF/CERT.RSA', data: Buffer.from('synthetic signature') });
  if (unsafe) entries.push({ name: '../escape', data: 'bad' });
  if (duplicate) entries.push({ name: 'classes.dex', data: 'duplicate' });
  if (collision) entries.push({ name: 'CLASSES.DEX', data: 'collision' });
  if (corrupt) entries[1].crcOverride = (crc32(entries[1].data) + 1) >>> 0;
  if (encrypted) entries[1].flags = 0x801;
  if (unsupported) entries[1].method = 99;
  return zip(entries);
}

function pe({ signed = false, truncated = false } = {}) {
  const dos = Buffer.alloc(0x80);
  dos.write('MZ', 0, 'ascii');
  dos.writeUInt32LE(0x80, 0x3c);
  const coff = Buffer.alloc(24);
  coff.writeUInt32LE(0x00004550, 0);
  coff.writeUInt16LE(0x8664, 4);
  coff.writeUInt16LE(1, 6);
  coff.writeUInt16LE(240, 20);
  const optional = Buffer.alloc(240);
  optional.writeUInt16LE(0x20b, 0);
  optional.writeUInt16LE(3, 68);
  optional.writeUInt32LE(16, 108);
  const section = Buffer.alloc(40);
  section.write('.text', 0, 'ascii');
  section.writeUInt32LE(0x200, 8);
  section.writeUInt32LE(0x1000, 12);
  section.writeUInt32LE(0x200, 16);
  section.writeUInt32LE(0x200, 20);
  section.writeUInt32LE(0x60000020, 36);
  const text = Buffer.alloc(0x200, 0xc3);
  const certificate = Buffer.from('synthetic certificate');
  if (signed) {
    optional.writeUInt32LE(0x400, 112 + 4 * 8);
    optional.writeUInt32LE(certificate.length, 112 + 4 * 8 + 4);
  }
  const result = Buffer.concat([dos, coff, optional, section, Buffer.alloc(0x200 - (dos.length + coff.length + optional.length + section.length)), text]);
  return truncated ? result.subarray(0, 100) : signed ? Buffer.concat([result, certificate]) : result;
}

function appimage({ indicator = true, invalid = false } = {}) {
  if (invalid) return Buffer.from('not an elf');
  const base = elf64();
  base[8] = 0x41;
  base[9] = 0x49;
  const suffix = indicator ? Buffer.concat([Buffer.from('hsqs'), Buffer.from('\n[Desktop Entry]\nName=Synthetic\n')]) : Buffer.alloc(0);
  return Buffer.concat([base, suffix]);
}

async function write(root, name, data) {
  const destination = path.join(root, name);
  await fs.mkdir(path.dirname(destination), { recursive: true });
  await fs.writeFile(destination, data);
}

export async function generateFixtures(root) {
  await fs.mkdir(root, { recursive: true });
  await write(root, 'valid.deb', deb());
  await write(root, 'unsafe.deb', deb({ unsafe: true }));
  await write(root, 'missing-control.deb', deb({ missingControl: true }));
  await write(root, 'corrupt.deb', deb({ corrupt: true }));
  await write(root, 'xz.deb', deb({ xz: true }));
  await write(root, 'invalid.deb', 'not an ar archive');
  await write(root, 'partial.deb', deb().subarray(0, 100));
  await write(root, 'valid.apk', apk());
  await write(root, 'binary-manifest.apk', apk({ binary: true }));
  await write(root, 'signed.apk', apk({ signed: true }));
  await write(root, 'unsafe.apk', apk({ unsafe: true }));
  await write(root, 'duplicate.apk', apk({ duplicate: true }));
  await write(root, 'collision.apk', apk({ collision: true }));
  await write(root, 'corrupt.apk', apk({ corrupt: true }));
  await write(root, 'encrypted.apk', apk({ encrypted: true }));
  await write(root, 'unsupported.apk', apk({ unsupported: true }));
  await write(root, 'invalid.apk', 'not a zip');
  await write(root, 'valid.exe', pe());
  await write(root, 'signed.exe', pe({ signed: true }));
  await write(root, 'truncated.exe', pe({ truncated: true }));
  await write(root, 'invalid.exe', 'not a pe');
  await write(root, 'valid.AppImage', appimage());
  await write(root, 'no-indicator.AppImage', appimage({ indicator: false }));
  await write(root, 'invalid.AppImage', appimage({ invalid: true }));
  await write(root, 'valid.zip', zip([{ name: 'folder/file.txt', data: 'hello' }, { name: 'fișier cu spații.txt', data: 'română' }]));
  await write(root, 'zip64.zip', zip64());
  await write(root, 'unsafe.zip', zip([{ name: '../escape', data: 'bad' }]));
  await write(root, 'duplicate.zip', zip([{ name: 'a.txt', data: 'one' }, { name: 'a.txt', data: 'two' }]));
  await write(root, 'collision.zip', zip([{ name: 'Readme.txt', data: 'one' }, { name: 'readme.txt', data: 'two' }]));
  await write(root, 'corrupt.zip', zip([{ name: 'a.txt', data: 'hello', crcOverride: 0 }]));
  await write(root, 'encrypted.zip', zip([{ name: 'a.txt', data: 'hello', flags: 0x801 }]));
  await write(root, 'unsupported.zip', zip([{ name: 'a.txt', data: 'hello', method: 99 }]));
  await write(root, 'bomb.zip', zip([{ name: 'bomb.bin', data: Buffer.alloc(1024 * 1024), method: 8 }]));
  await write(root, 'timeout.zip', zip([{ name: 'large.bin', data: Buffer.alloc(8 * 1024 * 1024, 1), method: 0 }]));
  await write(root, 'web-package.zip', zip([{ name: 'index.html', data: '<html><link rel="stylesheet" href="assets/app.css"></html>' }, { name: 'assets/app.css', data: 'body{}' }]));
  await write(root, 'web-missing.zip', zip([{ name: 'index.html', data: '<img src="missing.png">' }]));
  await write(root, 'unknown.bin', 'synthetic unknown bytes');
  const web = path.join(root, 'web site română');
  await write(web, 'index.html', '<html><link rel="stylesheet" href="assets/app.css"><img src="imagine.png"></html>');
  await write(web, 'assets/app.css', 'body { color: black; }');
  await write(web, 'imagine.png', Buffer.from([0x89, 0x50, 0x4e, 0x47]));
  await write(web, 'fișier.txt', 'conținut românesc');
  const brokenWeb = path.join(root, 'web broken');
  await write(brokenWeb, 'index.html', '<img src="missing.png"><a href="https://example.invalid/secret">remote</a>');
  await write(brokenWeb, 'Readme.txt', 'one');
  await write(brokenWeb, 'readme.txt', 'two');
  try {
    await fs.symlink('index.html', path.join(brokenWeb, 'link.html'));
  } catch {}
  return root;
}

export { zip, tar, ar, elf64 };

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await generateFixtures(path.resolve(process.argv[2] ?? 'fixtures/generated'));
}
