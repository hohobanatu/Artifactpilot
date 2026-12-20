import { includesBytes } from '../utils/bytes.js';
import { elfArchitecture, parseElf } from '../utils/elf.js';
import { makeCheck } from '../report.js';
import type { AdapterInput, AdapterResult } from './types.js';
import { adapterResult } from './types.js';
import { ensureDeadline } from '../utils/deadline.js';

const squashfsMagics = [
  new TextEncoder().encode('hsqs'),
  new TextEncoder().encode('sqsh'),
  new TextEncoder().encode('qshs'),
  new TextEncoder().encode('shsq'),
];

export async function inspectAppImage(input: AdapterInput): Promise<AdapterResult> {
  const { subject, target } = input;
  const limitations = [
    'ArtifactPilot never executes AppImage --appimage-extract.',
    'FUSE execution and extracted execution are separate verification scopes.',
    'Filesystem indicators do not prove that the payload is safe or runnable.',
  ];
  ensureDeadline(input.deadline);
  const info = parseElf(input.data, input.deadline);
  const aiMagic = input.data.byteLength > 10 && input.data[8] === 0x41 && input.data[9] === 0x49;
  const appImageText = includesBytes(input.data, new TextEncoder().encode('AppImage'), 0, Math.min(input.data.byteLength, 4096)) >= 0;
  const filesystemOffsets = squashfsMagics.map((magic) => includesBytes(input.data, magic)).filter((offset) => offset >= 0).sort((a, b) => a - b);
  const desktopPresent = includesBytes(input.data, new TextEncoder().encode('[Desktop Entry]')) >= 0;
  if (!info) {
    const identity = makeCheck({ kind: 'appimage', stage: 'identity', status: 'failed', reasonCode: 'invalid_elf', scope: 'appimage_elf', target, subject, summary: 'AppImage does not contain a readable ELF header' });
    const structure = makeCheck({ kind: 'appimage', stage: 'structure', status: 'failed', reasonCode: 'invalid_elf', scope: 'appimage_structure', target, subject, summary: 'AppImage structure is invalid' });
    return adapterResult([identity, structure], ['identity', 'structure'], [], limitations);
  }
  const architecture = elfArchitecture(info.machine);
  const identity = makeCheck({
    kind: 'appimage', stage: 'identity', status: 'passed', reasonCode: 'appimage_elf_present', scope: 'appimage_elf_metadata', target, subject,
    summary: `AppImage ELF ${info.bits}-bit ${architecture}`,
    details: { elfBits: info.bits, architecture, elfType: info.type, appImageMagic: aiMagic || appImageText, desktopEntryPresent: desktopPresent },
  });
  const structure = makeCheck({
    kind: 'appimage', stage: 'structure', status: filesystemOffsets.length > 0 ? 'passed' : 'blocked', reasonCode: filesystemOffsets.length > 0 ? 'appimage_filesystem_indicator_present' : 'filesystem_indicator_not_found', scope: 'elf_and_filesystem_indicators', target, subject,
    summary: filesystemOffsets.length > 0 ? 'AppImage ELF and filesystem indicators are present' : 'AppImage filesystem indicator was not found in the inspected bytes',
    details: { filesystemOffsets, squashfsIndicator: filesystemOffsets.length > 0, glibcVersions: info.glibcVersions, sections: info.sections.length },
  });
  const dependencies = makeCheck({
    kind: 'appimage', stage: 'dependencies', status: 'unknown', reasonCode: 'elf_metadata_only', scope: 'metadata_only', target, subject, required: false,
    summary: 'ELF version requirements were read; no dependency solve or execution was performed',
    details: { glibcVersions: info.glibcVersions, architecture },
  });
  return adapterResult([identity, structure, dependencies], ['identity', 'structure'], filesystemOffsets.length === 0 ? ['AppImage filesystem indicator is unavailable; runtime verification remains incomplete.'] : [], limitations, ['fuse-or-safe-extractor', 'disposable-linux-rootfs']);
}
