import { includesBytes, safeNumber, u16, u32, u64 } from './bytes.js';
import { ensureDeadline } from './deadline.js';
import { ArtifactPilotError } from '../errors.js';

export interface ElfSection {
  name: string;
  type: number;
  offset: number;
  size: number;
}

export interface ElfInfo {
  bits: 32 | 64;
  littleEndian: boolean;
  type: number;
  machine: number;
  machineName: string;
  sections: ElfSection[];
  glibcVersions: string[];
}

const machines: Record<number, string> = {
  3: 'x86',
  8: 'mips',
  40: 'arm',
  62: 'x86_64',
  183: 'aarch64',
  243: 'riscv64',
};

function sectionTable(buffer: Uint8Array, bits: 32 | 64, littleEndian: boolean): { offset: number; entrySize: number; count: number; namesIndex: number } {
  if (bits === 32) {
    const offset = u32(buffer, 32, littleEndian);
    const entrySize = u16(buffer, 46, littleEndian);
    let count = u16(buffer, 48, littleEndian);
    let namesIndex = u16(buffer, 50, littleEndian);
    if (count === 0 || namesIndex === 0xffff) {
      const firstOffset = offset;
      const firstSize = u32(buffer, firstOffset + 20, littleEndian);
      if (count === 0) {
        count = firstSize;
      }
      if (namesIndex === 0xffff) {
        namesIndex = u32(buffer, firstOffset + 24, littleEndian);
      }
    }
    return { offset, entrySize, count, namesIndex };
  }
  const offset = safeNumber(u64(buffer, 40, littleEndian), 'ELF section table offset');
  const entrySize = u16(buffer, 58, littleEndian);
  let count = u16(buffer, 60, littleEndian);
  let namesIndex = u16(buffer, 62, littleEndian);
  if (count === 0 || namesIndex === 0xffff) {
    const firstSize = safeNumber(u64(buffer, offset + 32, littleEndian), 'ELF section count');
    if (count === 0) {
      count = firstSize;
    }
    if (namesIndex === 0xffff) {
      namesIndex = safeNumber(u64(buffer, offset + 40, littleEndian), 'ELF section names index');
    }
  }
  return { offset, entrySize, count, namesIndex };
}

function sectionHeader(buffer: Uint8Array, tableOffset: number, entrySize: number, index: number, bits: 32 | 64, littleEndian: boolean): ElfSection {
  const offset = tableOffset + index * entrySize;
  const nameOffset = u32(buffer, offset, littleEndian);
  const type = u32(buffer, offset + 4, littleEndian);
  if (bits === 32) {
    return {
      name: '',
      type,
      offset: u32(buffer, offset + 16, littleEndian),
      size: u32(buffer, offset + 20, littleEndian),
    };
  }
  return {
    name: '',
    type,
    offset: safeNumber(u64(buffer, offset + 24, littleEndian), 'ELF section offset'),
    size: safeNumber(u64(buffer, offset + 32, littleEndian), 'ELF section size'),
  };
}

function sectionName(buffer: Uint8Array, names: Uint8Array, offset: number): string {
  if (offset >= names.byteLength) {
    return '';
  }
  let end = offset;
  while (end < names.byteLength && names[end] !== 0) {
    end += 1;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(names.subarray(offset, end));
}

function glibcVersions(buffer: Uint8Array, sections: ElfSection[]): string[] {
  const versions = new Set<string>();
  const pattern = /GLIBC_[0-9]+\.[0-9]+/g;
  for (const section of sections) {
    if (!['.dynstr', '.gnu.version_r', '.gnu.version_d'].includes(section.name)) {
      continue;
    }
    if (section.offset + section.size > buffer.byteLength) {
      continue;
    }
    const text = new TextDecoder('latin1').decode(buffer.subarray(section.offset, section.offset + section.size));
    for (const match of text.matchAll(pattern)) {
      versions.add(match[0]);
    }
  }
  return [...versions].sort((left, right) => {
    const parse = (value: string): number[] => value.slice(6).split('.').map(Number);
    const a = parse(left);
    const b = parse(right);
    return (a[0] - b[0]) || ((a[1] ?? 0) - (b[1] ?? 0)) || left.localeCompare(right);
  });
}

function parseElfUnsafe(buffer: Uint8Array, deadline?: number): ElfInfo | null {
  if (buffer.byteLength < 16 || buffer[0] !== 0x7f || buffer[1] !== 0x45 || buffer[2] !== 0x4c || buffer[3] !== 0x46) {
    return null;
  }
  const bits = buffer[4] === 1 ? 32 : buffer[4] === 2 ? 64 : null;
  const encoding = buffer[5];
  if (bits === null || (encoding !== 1 && encoding !== 2)) {
    return null;
  }
  const littleEndian = encoding === 1;
  const headerSize = bits === 32 ? 52 : 64;
  if (buffer.byteLength < headerSize) {
    return null;
  }
  const type = u16(buffer, 16, littleEndian);
  const machine = u16(buffer, 18, littleEndian);
  const table = sectionTable(buffer, bits, littleEndian);
  if (table.entrySize < (bits === 32 ? 40 : 64) || table.count > 4096 || table.namesIndex >= table.count) {
    return null;
  }
  const sections: ElfSection[] = [];
  for (let index = 0; index < table.count; index += 1) {
    ensureDeadline(deadline);
    try {
      sections.push(sectionHeader(buffer, table.offset, table.entrySize, index, bits, littleEndian));
    } catch {
      return null;
    }
  }
  const namesSection = sections[table.namesIndex];
  if (!namesSection || namesSection.offset + namesSection.size > buffer.byteLength) {
    return null;
  }
  const names = buffer.subarray(namesSection.offset, namesSection.offset + namesSection.size);
  for (let index = 0; index < sections.length; index += 1) {
    sections[index].name = sectionName(buffer, names, u32(buffer, table.offset + index * table.entrySize, littleEndian));
  }
  return {
    bits,
    littleEndian,
    type,
    machine,
    machineName: machines[machine] ?? `machine_${machine}`,
    sections,
    glibcVersions: glibcVersions(buffer, sections),
  };
}

export function parseElf(buffer: Uint8Array, deadline?: number): ElfInfo | null {
  try {
    return parseElfUnsafe(buffer, deadline);
  } catch (error) {
    if (error instanceof ArtifactPilotError && error.code === 'timeout') throw error;
    return null;
  }
}

export function glibcFloor(versions: string[]): string | undefined {
  if (versions.length === 0) return undefined;
  const parse = (value: string): number[] => value.replace(/^GLIBC_/, '').split('.').map(Number);
  return [...versions].sort((left, right) => {
    const a = parse(left);
    const b = parse(right);
    return (a[0] - b[0]) || ((a[1] ?? 0) - (b[1] ?? 0)) || left.localeCompare(right);
  }).at(-1);
}

export function elfArchitecture(machine: number): string {
  const names: Record<number, string> = {
    3: 'x86',
    40: 'arm',
    62: 'x64',
    183: 'arm64',
    8: 'mips',
    243: 'riscv64',
  };
  return names[machine] ?? `unknown-${machine}`;
}

export function hasElfMagic(buffer: Uint8Array): boolean {
  return includesBytes(buffer, new Uint8Array([0x7f, 0x45, 0x4c, 0x46]), 0, 4) === 0;
}
