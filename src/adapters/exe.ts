import { ascii, ensureRange, u16, u32 } from '../utils/bytes.js';
import { ArtifactPilotError } from '../errors.js';
import { makeCheck } from '../report.js';
import type { AdapterInput, AdapterResult } from './types.js';
import { adapterResult } from './types.js';
import { ensureDeadline } from '../utils/deadline.js';

interface PeInfo {
  machine: number;
  machineName: string;
  sections: Array<{ name: string; virtualAddress: number; virtualSize: number; rawOffset: number; rawSize: number; characteristics: number }>;
  subsystem: number;
  imports: string[];
  signaturePresent: boolean;
  certificateOffset: number;
  certificateSize: number;
  peOffset: number;
}

const machineNames: Record<number, string> = {
  0x14c: 'x86',
  0x8664: 'x64',
  0xaa64: 'arm64',
  0x1c0: 'arm',
  0x200: 'ia64',
};

function rvaToOffset(info: PeInfo, rva: number, dataLength: number): number | undefined {
  for (const section of info.sections) {
    const span = Math.max(section.virtualSize, section.rawSize);
    if (rva >= section.virtualAddress && rva < section.virtualAddress + span) {
      const offset = section.rawOffset + (rva - section.virtualAddress);
      if (offset >= section.rawOffset && offset < section.rawOffset + section.rawSize && offset < dataLength) return offset;
    }
  }
  return undefined;
}

function parsePe(data: Uint8Array, deadline?: number): PeInfo {
  ensureRange(data, 0, 64, 'DOS header');
  if (data[0] !== 0x4d || data[1] !== 0x5a) throw Object.assign(new Error('Not a PE file'), { code: 'not_pe' });
  const peOffset = u32(data, 0x3c, true);
  ensureRange(data, peOffset, 24, 'PE header');
  if (u32(data, peOffset, true) !== 0x00004550) throw Object.assign(new Error('PE signature is missing'), { code: 'not_pe' });
  const machine = u16(data, peOffset + 4, true);
  const sectionCount = u16(data, peOffset + 6, true);
  const optionalSize = u16(data, peOffset + 20, true);
  if (sectionCount > 96 || optionalSize < 2) throw Object.assign(new Error('PE header is invalid'), { code: 'corrupt_input' });
  const optional = peOffset + 24;
  ensureRange(data, optional, optionalSize, 'PE optional header');
  const magic = u16(data, optional, true);
  if (magic !== 0x10b && magic !== 0x20b) throw Object.assign(new Error('PE optional header is unsupported'), { code: 'unsupported_format' });
  const subsystem = u16(data, optional + 68, true);
  const directoryCount = u32(data, optional + (magic === 0x10b ? 92 : 108), true);
  const directories = optional + (magic === 0x10b ? 96 : 112);
  const sections: PeInfo['sections'] = [];
  const sectionTable = optional + optionalSize;
  for (let index = 0; index < sectionCount; index += 1) {
    ensureDeadline(deadline);
    const offset = sectionTable + index * 40;
    ensureRange(data, offset, 40, 'PE section header');
    sections.push({
      name: ascii(data, offset, 8),
      virtualSize: u32(data, offset + 8, true),
      virtualAddress: u32(data, offset + 12, true),
      rawSize: u32(data, offset + 16, true),
      rawOffset: u32(data, offset + 20, true),
      characteristics: u32(data, offset + 36, true),
    });
  }
  const info: PeInfo = { machine, machineName: machineNames[machine] ?? `unknown-${machine}`, sections, subsystem, imports: [], signaturePresent: false, certificateOffset: 0, certificateSize: 0, peOffset };
  const directory = (index: number): { offset: number; size: number } | undefined => {
    if (index >= directoryCount || directories + index * 8 + 8 > optional + optionalSize) return undefined;
    return { offset: u32(data, directories + index * 8, true), size: u32(data, directories + index * 8 + 4, true) };
  };
  const imports = directory(1);
  if (imports && imports.size >= 20) {
    const start = rvaToOffset(info, imports.offset, data.byteLength);
    if (start !== undefined) {
      for (let index = 0; index < 256; index += 1) {
        ensureDeadline(deadline);
        const descriptor = start + index * 20;
        if (descriptor + 20 > data.byteLength) break;
        const nameRva = u32(data, descriptor + 12, true);
        const firstThunk = u32(data, descriptor + 16, true);
        if (nameRva === 0 && firstThunk === 0 && u32(data, descriptor, true) === 0) break;
        const nameOffset = rvaToOffset(info, nameRva, data.byteLength);
        if (nameOffset !== undefined) {
          const name = ascii(data, nameOffset, Math.min(256, data.byteLength - nameOffset));
          if (name && !info.imports.includes(name)) info.imports.push(name);
        }
      }
    }
  }
  const certificate = directory(4);
  if (certificate && certificate.size > 0) {
    ensureRange(data, certificate.offset, certificate.size, 'PE certificate table');
    info.signaturePresent = true;
    info.certificateOffset = certificate.offset;
    info.certificateSize = certificate.size;
  }
  return info;
}

export async function inspectExe(input: AdapterInput): Promise<AdapterResult> {
  const { subject, target } = input;
  const limitations = [
    'No EXE is launched by ArtifactPilot.',
    'Wine smoke testing is not native Windows proof.',
    'Authenticode presence is not certificate or signature verification.',
  ];
  let info: PeInfo;
  try {
    info = parsePe(input.data, input.deadline);
  } catch (error) {
    if (error instanceof ArtifactPilotError && error.code === 'timeout') throw error;
    const code = error instanceof Error && 'code' in error ? String(error.code) : 'invalid_pe';
    const identity = makeCheck({ kind: 'exe', stage: 'identity', status: 'failed', reasonCode: code, scope: 'pe_header', target, subject, summary: 'PE identity could not be parsed' });
    const structure = makeCheck({ kind: 'exe', stage: 'structure', status: 'failed', reasonCode: code, scope: 'pe_structure', target, subject, summary: 'PE structure is invalid' });
    return adapterResult([identity, structure], ['identity', 'structure'], [], limitations);
  }
  const identity = makeCheck({
    kind: 'exe', stage: 'identity', status: 'passed', reasonCode: 'pe_identity_present', scope: 'coff_optional_header', target, subject,
    summary: `PE ${info.machineName} subsystem ${info.subsystem}`,
    details: { machine: info.machineName, machineId: info.machine, subsystem: info.subsystem, sections: info.sections.length },
  });
  const structure = makeCheck({
    kind: 'exe', stage: 'structure', status: 'passed', reasonCode: 'valid_pe_structure', scope: 'pe_sections_imports', target, subject,
    summary: 'PE headers, sections and import metadata are structurally readable',
    details: { sections: info.sections.map((section) => ({ name: section.name, virtualSize: section.virtualSize, rawSize: section.rawSize, characteristics: section.characteristics })), imports: info.imports.sort() },
  });
  const signature = makeCheck({
    kind: 'exe', stage: 'structure', status: info.signaturePresent ? 'blocked' : 'passed', reasonCode: info.signaturePresent ? 'trusted_authenticode_verifier_required' : 'no_signature_present', scope: 'signature_presence_not_verification', target, subject, required: false, suffix: 'signature',
    summary: info.signaturePresent ? 'PE certificate table is present but not verified' : 'No PE certificate table was detected',
    details: { signaturePresent: info.signaturePresent, signatureVerified: false, certificateSize: info.certificateSize },
  });
  const dependencies = makeCheck({
    kind: 'exe', stage: 'dependencies', status: 'unknown', reasonCode: 'import_metadata_only', scope: 'metadata_only', target, subject, required: false,
    summary: 'PE imports were read; no dependency resolution or execution was performed',
    details: { imports: info.imports.sort() },
  });
  return adapterResult([identity, structure, signature, dependencies], ['identity', 'structure'], [], limitations, ['native-windows', 'trusted-authenticode-verifier']);
}
