import { parseZip, readZipEntry, type ZipInfo } from '../utils/zip.js';
import { extractReferences, resolveReference } from '../utils/references.js';
import { ArtifactPilotError } from '../errors.js';
import { makeCheck } from '../report.js';
import { checkZip } from './apk.js';
import type { AdapterInput, AdapterResult } from './types.js';
import { adapterResult } from './types.js';
import { ensureDeadline } from '../utils/deadline.js';

export async function inspectZip(input: AdapterInput): Promise<AdapterResult> {
  const { subject, target } = input;
  const limitations = [
    'ZIP entries are inspected in memory and are never extracted into a user tree.',
    'Encrypted entries and expansion beyond configured limits remain blocked.',
    'Legacy non-UTF-8 ZIP name encodings are decoded lossily.',
  ];
  let info: ZipInfo;
  try {
    info = parseZip(input.data, { maxEntries: 4096, deadline: input.deadline });
  } catch (error) {
    if (error instanceof ArtifactPilotError && error.code === 'timeout') throw error;
    const code = error instanceof Error && 'code' in error ? String(error.code) : 'invalid_zip';
    const identity = makeCheck({ kind: 'zip', stage: 'identity', status: 'failed', reasonCode: code, scope: 'zip_container', target, subject, summary: 'ZIP container could not be parsed' });
    const structure = makeCheck({ kind: 'zip', stage: 'structure', status: 'failed', reasonCode: code, scope: 'zip_structure', target, subject, summary: 'ZIP structure is invalid' });
    return adapterResult([identity, structure], ['identity', 'structure'], [], limitations);
  }
  const safety = checkZip(input.data, info, input.maxBytes, input.deadline);
  const identity = makeCheck({
    kind: 'zip', stage: 'identity', status: 'passed', reasonCode: 'zip_identity_present', scope: 'zip_directory', target, subject,
    summary: `ZIP with ${info.entries.length} entries`,
    details: { entries: info.entries.length, files: info.entries.map((entry) => ({ name: entry.name, bytes: entry.uncompressedSize, crc32: entry.crc32 })), zip64: info.zip64, commentPresent: info.comment.length > 0, offsetDelta: info.offsetDelta, apkSigningBlock: info.apkSigningBlock },
  });
  const structure = makeCheck({
    kind: 'zip', stage: 'structure', status: safety.status, reasonCode: safety.reason, scope: 'central_local_crc_and_safety', target, subject,
    summary: safety.status === 'passed' ? 'ZIP central, local and CRC checks passed' : `ZIP structure is ${safety.status}`,
    details: { unsafeEntries: safety.unsafe, duplicateEntries: safety.duplicates, collisions: safety.collisions, corruptedEntries: safety.corrupted, encryptedEntries: safety.encrypted, totalUncompressed: safety.totalUncompressed, zip64: info.zip64 },
  });
  const dependencies = makeCheck({
    kind: 'zip', stage: 'dependencies', status: 'unknown', reasonCode: 'archive_metadata_only', scope: 'metadata_only', target, subject, required: false,
    summary: 'Archive metadata was read; no dependency resolution was performed',
  });
  const checks = [identity, structure, dependencies];
  const warnings: string[] = [];
  const capabilitiesNeeded = ['archive-inspection'];
  const index = info.entries.find((entry) => entry.name === 'index.html' && !entry.name.endsWith('/'));
  if (index) {
    let webStatus: 'passed' | 'failed' | 'blocked' = 'passed';
    let webReason = 'packaged_web_references_resolve';
    const missing: string[] = [];
    const invalid: string[] = [];
    const remote: string[] = [];
    try {
      const html = readZipEntry(input.data, info, index, 16 * 1024 * 1024);
      const references = extractReferences(html);
      remote.push(...references.remote);
      const names = new Set(info.entries.map((entry) => entry.name));
      for (const reference of references.local) {
        ensureDeadline(input.deadline);
        const resolved = resolveReference(index.name, reference);
        if (!resolved) {
          invalid.push(reference);
        } else if (!names.has(resolved)) {
          missing.push(resolved);
        }
      }
      if (missing.length > 0 || invalid.length > 0) {
        webStatus = 'failed';
        webReason = invalid.length > 0 ? 'unsafe_web_references' : 'missing_web_references';
      }
    } catch (error) {
      if (error instanceof ArtifactPilotError && error.code === 'timeout') throw error;
      webStatus = 'blocked';
      webReason = error instanceof Error && 'code' in error ? String(error.code) : 'web_package_read_failed';
    }
    checks.push(makeCheck({
      kind: 'zip', stage: 'structure', status: webStatus, reasonCode: webReason, scope: 'packaged_web_references', target, subject, required: false, suffix: 'web',
      summary: webStatus === 'passed' ? 'Packaged web references resolve inside the archive' : `Packaged web inspection is ${webStatus}`,
      details: { missingReferences: missing, invalidReferences: invalid, remoteReferenceCount: remote.length },
    }));
    identity.details = { ...identity.details, webPackage: true };
    capabilitiesNeeded.push('offline-browser');
    if (remote.length > 0) warnings.push('Remote web references were recorded but not followed.');
  }
  return adapterResult(checks, ['identity', 'structure'], warnings, limitations, capabilitiesNeeded);
}
