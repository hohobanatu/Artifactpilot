import { gunzipSync } from 'node:zlib';
import { ArtifactPilotError, fail } from '../errors.js';
import { parseAr, arMember } from '../utils/ar.js';
import { parseTar, type TarEntry } from '../utils/tar.js';
import { parseElf, elfArchitecture, glibcFloor } from '../utils/elf.js';
import { collisionKey, safeArchivePath } from '../utils/paths.js';
import { makeCheck } from '../report.js';
import type { AdapterInput, AdapterResult } from './types.js';
import { adapterResult } from './types.js';
import { ensureDeadline } from '../utils/deadline.js';

const scriptNames = ['preinst', 'postinst', 'prerm', 'postrm'];

function decompressTar(name: string, data: Uint8Array, maxBytes: number, deadline?: number): TarEntry[] {
  const lower = name.toLowerCase();
  if ((data[0] === 0xfd && data[1] === 0x37 && data[2] === 0x7a && data[3] === 0x58 && data[4] === 0x5a && data[5] === 0x00) || lower.endsWith('.xz')) {
    fail('unsupported_compression', 'XZ compression is not available in this Node runtime');
  }
  if ((data[0] === 0x1f && data[1] === 0x8b) || lower.endsWith('.gz')) {
    return parseTar(gunzipSync(data, { maxOutputLength: maxBytes }), 4096, maxBytes, deadline);
  }
  if ((data[0] === 0x28 && data[1] === 0xb5 && data[2] === 0x2f && data[3] === 0xfd) || lower.endsWith('.zst')) {
    fail('unsupported_compression', 'Zstandard compression is not available in this Node runtime');
  }
  if (lower.includes('bzip2') || lower.endsWith('.bz2') || (data[0] === 0x42 && data[1] === 0x5a)) {
    fail('unsupported_compression', 'Bzip2 compression is not available in this Node runtime');
  }
  return parseTar(data, 4096, maxBytes, deadline);
}

function controlFields(entries: TarEntry[]): { fields: Record<string, string>; scripts: string[]; controlPath: string | undefined } {
  const control = entries.find((entry) => entry.name.replace(/^\.\//, '') === 'control');
  if (!control) return { fields: {}, scripts: [], controlPath: undefined };
  const text = new TextDecoder('utf-8', { fatal: false }).decode(control.data);
  const fields: Record<string, string> = {};
  let current = '';
  for (const line of text.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && current) {
      fields[current] += ` ${line.trim()}`;
    } else {
      const match = /^([A-Za-z0-9-]+):\s*(.*)$/.exec(line);
      if (match) {
        current = match[1].toLowerCase();
        fields[current] = match[2];
      }
    }
  }
  const scripts = entries.map((entry) => entry.name.replace(/^\.\//, '').split('/').pop() ?? '').filter((name) => scriptNames.includes(name));
  return { fields, scripts, controlPath: control.name };
}

function dependencyNames(value: string | undefined): string[] {
  if (!value) return [];
  return [...new Set(value.split(',').map((part) => /^\s*([A-Za-z0-9][A-Za-z0-9+.-]*)/.exec(part)?.[1] ?? '').filter(Boolean))].sort();
}

function dataSafety(entries: TarEntry[], deadline?: number): { unsafe: string[]; duplicates: string[]; collisions: string[]; regular: TarEntry[] } {
  const unsafe: string[] = [];
  const duplicates: string[] = [];
  const collisions: string[] = [];
  const regular: TarEntry[] = [];
  const seen = new Set<string>();
  const collisionSeen = new Map<string, string>();
  for (const entry of entries) {
    ensureDeadline(deadline);
    const safe = safeArchivePath(entry.name);
    if (safe.absolute || safe.traversal || ['1', '2', '3', '4', '6'].includes(entry.type)) {
      unsafe.push(entry.name);
    }
    if (seen.has(entry.name)) duplicates.push(entry.name);
    seen.add(entry.name);
    const key = collisionKey(safe.normalized);
    const previous = collisionSeen.get(key);
    if (previous && previous !== entry.name) collisions.push(`${previous} <> ${entry.name}`);
    collisionSeen.set(key, entry.name);
    if (entry.type === '0' || entry.type === '\0') regular.push(entry);
  }
  return { unsafe: [...new Set(unsafe)], duplicates: [...new Set(duplicates)], collisions: [...new Set(collisions)], regular };
}

export async function inspectDeb(input: AdapterInput): Promise<AdapterResult> {
  const { subject, target } = input;
  const warnings: string[] = [];
  const limitations = [
    'DEB metadata inspection does not solve dependencies or prove installation.',
    'Maintainer scripts are reported but never executed by ArtifactPilot.',
    'XZ, Zstandard and bzip2 data archives require a trusted host decoder.',
  ];
  let entries: ReturnType<typeof parseAr>;
  try {
    entries = parseAr(input.data, 64, input.deadline);
  } catch (error) {
    if (error instanceof ArtifactPilotError && error.code === 'timeout') throw error;
    const code = error instanceof Error && 'code' in error ? String(error.code) : 'invalid_deb';
    const identity = makeCheck({ kind: 'deb', stage: 'identity', status: 'failed', reasonCode: code, scope: 'ar_metadata', target, subject, summary: 'DEB ar metadata could not be parsed' });
    const structure = makeCheck({ kind: 'deb', stage: 'structure', status: 'failed', reasonCode: code, scope: 'ar_structure', target, subject, summary: 'DEB structure is invalid' });
    return adapterResult([identity, structure], ['identity', 'structure'], warnings, limitations);
  }
  const debianBinary = arMember(entries, 'debian-binary');
  const controlArchive = arMember(entries, 'control.tar');
  const dataArchive = arMember(entries, 'data.tar');
  let controlEntries: TarEntry[] = [];
  let dataEntries: TarEntry[] = [];
  let structureStatus: 'passed' | 'failed' | 'blocked' = 'passed';
  let structureReason = 'valid_deb_structure';
  try {
    if (!debianBinary || new TextDecoder('ascii').decode(debianBinary.data).trim() !== '2.0') {
      structureStatus = 'failed';
      structureReason = 'unsupported_deb_version';
    }
    if (!controlArchive || !dataArchive) {
      structureStatus = 'failed';
      structureReason = 'missing_control_or_data_archive';
    } else {
      controlEntries = decompressTar(controlArchive.name, controlArchive.data, input.maxBytes, input.deadline);
      dataEntries = decompressTar(dataArchive.name, dataArchive.data, input.maxBytes, input.deadline);
    }
  } catch (error) {
    if (error instanceof ArtifactPilotError && error.code === 'timeout') throw error;
    const code = error instanceof Error && 'code' in error ? String(error.code) : 'corrupt_input';
    structureStatus = code === 'unsupported_compression' || code === 'limit_exceeded' ? 'blocked' : 'failed';
    structureReason = code;
    warnings.push(`DEB archive inspection stopped: ${code}`);
  }
  const safety = dataSafety(dataEntries, input.deadline);
  if (structureStatus === 'passed' && (safety.unsafe.length > 0 || safety.duplicates.length > 0 || safety.collisions.length > 0)) {
    structureStatus = 'failed';
    structureReason = safety.unsafe.length > 0 ? 'unsafe_data_archive_entries' : safety.duplicates.length > 0 ? 'duplicate_data_entries' : 'case_unicode_collisions';
  }
  const { fields, scripts } = controlFields(controlEntries);
  const packageName = fields.package;
  const version = fields.version;
  const architecture = fields.architecture;
  const dependencies = dependencyNames(fields.depends);
  const elfInfo = safety.regular.filter((entry) => entry.data[0] === 0x7f && entry.data[1] === 0x45 && entry.data[2] === 0x4c && entry.data[3] === 0x46).map((entry) => parseElf(entry.data, input.deadline)).filter((info) => info !== null);
  const glibcVersions = [...new Set(elfInfo.flatMap((info) => info.glibcVersions))].sort();
  const floor = glibcFloor(glibcVersions);
  const architectures = [...new Set(elfInfo.map((info) => elfArchitecture(info.machine)))].sort();
  const hasLaunchable = safety.regular.some((entry) => /(^|\/)(usr\/)?(bin|sbin|lib)\//.test(entry.name) || entry.name.endsWith('.desktop') || parseElf(entry.data, input.deadline) !== null);
  const identityStatus = packageName && version && architecture && debianBinary ? 'passed' : 'failed';
  const identity = makeCheck({
    kind: 'deb', stage: 'identity', status: identityStatus, reasonCode: identityStatus === 'passed' ? 'deb_identity_present' : 'invalid_deb_metadata', scope: 'control_metadata', target, subject,
    summary: identityStatus === 'passed' ? `DEB ${packageName} ${version} ${architecture}` : 'DEB identity metadata is incomplete',
    details: { package: packageName ?? '', version: version ?? '', architecture: architecture ?? '', dependencies, maintainerScripts: scripts, glibcVersions, glibcFloor: floor ?? '', architectures, hasLaunchable },
  });
  const structure = makeCheck({
    kind: 'deb', stage: 'structure', status: structureStatus, reasonCode: structureReason, scope: 'ar_control_data_structure', target, subject,
    summary: structureStatus === 'passed' ? 'DEB ar, control and data structures are valid' : `DEB structure is ${structureStatus}`,
    details: { controlEntries: controlEntries.length, dataEntries: dataEntries.length, unsafeEntries: safety.unsafe, duplicateEntries: safety.duplicates, collisions: safety.collisions, maintainerScripts: scripts, glibcVersions, architectures },
  });
  const dependenciesCheck = makeCheck({
    kind: 'deb', stage: 'dependencies', status: 'unknown', reasonCode: 'solver_simulation_required', scope: 'metadata_only', target, subject, required: false,
    summary: 'Dependency metadata was read; no solver simulation or installation was performed',
    details: { dependencies },
  });
  warnings.push(...safety.unsafe.map((name) => `Unsafe DEB data entry: ${name}`));
  limitations.push('Likely glibc versions are informational and do not prove target compatibility.');
  return adapterResult([identity, structure, dependenciesCheck], ['identity', 'structure'], warnings, limitations, ['debian-dependency-solver', 'disposable-ubuntu-rootfs']);
}
