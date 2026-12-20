import { crc32 } from '../utils/crc32.js';
import { parseManifest } from '../utils/axml.js';
import { parseZip, readZipEntry, zipEntryKind, type ZipInfo } from '../utils/zip.js';
import { collisionKey, safeArchivePath } from '../utils/paths.js';
import { ArtifactPilotError } from '../errors.js';
import { makeCheck } from '../report.js';
import type { AdapterInput, AdapterResult } from './types.js';
import { adapterResult } from './types.js';
import { ensureDeadline } from '../utils/deadline.js';

export interface ZipSafety {
  status: 'passed' | 'failed' | 'blocked';
  reason: string;
  unsafe: string[];
  duplicates: string[];
  collisions: string[];
  corrupted: string[];
  encrypted: number;
  totalUncompressed: number;
}

export function checkZip(buffer: Uint8Array, info: ZipInfo, maxBytes: number, deadline?: number): ZipSafety {
  const result: ZipSafety = { status: 'passed', reason: 'valid_zip_structure', unsafe: [], duplicates: [], collisions: [], corrupted: [], encrypted: 0, totalUncompressed: 0 };
  const seen = new Set<string>();
  const collisionSeen = new Map<string, string>();
  for (const entry of info.entries) {
    ensureDeadline(deadline);
    const safe = safeArchivePath(entry.name);
    const kind = zipEntryKind(entry);
    if (safe.absolute || safe.traversal || kind === 'symlink' || kind === 'special') result.unsafe.push(entry.name);
    if (seen.has(entry.name)) result.duplicates.push(entry.name);
    seen.add(entry.name);
    const key = collisionKey(safe.normalized);
    const previous = collisionSeen.get(key);
    if (previous && previous !== entry.name) result.collisions.push(`${previous} <> ${entry.name}`);
    collisionSeen.set(key, entry.name);
    if ((entry.flags & 1) !== 0) result.encrypted += 1;
    result.totalUncompressed += entry.uncompressedSize;
    if (kind === 'directory') continue;
    if (entry.uncompressedSize > 16 * 1024 * 1024 || result.totalUncompressed > maxBytes || (entry.compressedSize > 0 && entry.uncompressedSize / entry.compressedSize > 100)) {
      result.status = 'blocked';
      result.reason = 'expansion_limit_exceeded';
      continue;
    }
    try {
      const data = readZipEntry(buffer, info, entry, 16 * 1024 * 1024);
      if (crc32(data) !== entry.crc32) {
        result.corrupted.push(entry.name);
      }
    } catch (error) {
      const code = error instanceof Error && 'code' in error ? String(error.code) : 'corrupt_input';
      if (code === 'encrypted_entry' || code === 'unsupported_compression' || code === 'limit_exceeded') {
        result.status = 'blocked';
        result.reason = code;
      } else {
        result.corrupted.push(entry.name);
      }
    }
  }
  if (result.unsafe.length > 0) {
    result.status = 'failed';
    result.reason = 'unsafe_zip_entries';
  } else if (result.duplicates.length > 0) {
    result.status = 'failed';
    result.reason = 'duplicate_zip_entries';
  } else if (result.collisions.length > 0) {
    result.status = 'failed';
    result.reason = 'case_unicode_collisions';
  } else if (result.corrupted.length > 0) {
    result.status = 'failed';
    result.reason = 'crc_mismatch';
  } else if (result.encrypted > 0 && result.status === 'passed') {
    result.status = 'blocked';
    result.reason = 'encrypted_entries_require_trusted_decryption';
  }
  return result;
}

export async function inspectApk(input: AdapterInput): Promise<AdapterResult> {
  const { subject, target } = input;
  const warnings: string[] = [];
  const limitations = [
    'APK inspection does not attach to or control a device or emulator.',
    'Signature presence is not signature verification; a trusted apksigner observation is required.',
    'Binary Android manifest support is limited to package, SDK and permission metadata.',
  ];
  let info: ZipInfo;
  try {
    info = parseZip(input.data, { maxEntries: 4096, deadline: input.deadline });
  } catch (error) {
    if (error instanceof ArtifactPilotError && error.code === 'timeout') throw error;
    const code = error instanceof Error && 'code' in error ? String(error.code) : 'invalid_apk';
    const identity = makeCheck({ kind: 'apk', stage: 'identity', status: 'failed', reasonCode: code, scope: 'apk_container', target, subject, summary: 'APK container could not be parsed' });
    const structure = makeCheck({ kind: 'apk', stage: 'structure', status: 'failed', reasonCode: code, scope: 'zip_structure', target, subject, summary: 'APK ZIP structure is invalid' });
    return adapterResult([identity, structure], ['identity', 'structure'], warnings, limitations);
  }
  const safety = checkZip(input.data, info, input.maxBytes, input.deadline);
  const manifestEntry = info.entries.find((entry) => entry.name === 'AndroidManifest.xml');
  let manifest: ReturnType<typeof parseManifest> = null;
  let manifestError = '';
  if (manifestEntry) {
    try {
      manifest = parseManifest(readZipEntry(input.data, info, manifestEntry, 16 * 1024 * 1024), input.deadline);
    } catch (error) {
      if (error instanceof ArtifactPilotError && error.code === 'timeout') throw error;
      manifestError = error instanceof Error && 'code' in error ? String(error.code) : 'manifest_read_failed';
    }
  }
  const identityStatus = manifest?.package ? 'passed' : 'failed';
  const identity = makeCheck({
    kind: 'apk', stage: 'identity', status: identityStatus, reasonCode: identityStatus === 'passed' ? 'apk_identity_present' : manifestError || (manifestEntry ? 'unsupported_manifest_format' : 'missing_android_manifest'), scope: 'android_manifest', target, subject,
    summary: identityStatus === 'passed' ? `APK ${manifest?.package}` : 'APK identity metadata is missing or unsupported',
    details: {
      package: manifest?.package ?? '',
      versionCode: manifest?.versionCode ?? '',
      versionName: manifest?.versionName ?? '',
      minSdkVersion: manifest?.minSdkVersion ?? '',
      targetSdkVersion: manifest?.targetSdkVersion ?? '',
      permissions: manifest?.permissions ?? [],
      manifestFormat: manifest?.format ?? 'unavailable',
    },
  });
  const signaturePresent = info.apkSigningBlock || info.entries.some((entry) => /^META-INF\/.+\.(RSA|DSA|EC)$/i.test(entry.name));
  const signature = makeCheck({
    kind: 'apk', stage: 'structure', status: signaturePresent ? 'blocked' : 'passed', reasonCode: signaturePresent ? 'trusted_apksigner_required' : 'no_signature_present', scope: 'signature_presence_not_verification', target, subject, required: false, suffix: 'signature',
    summary: signaturePresent ? 'APK signing material is present but not cryptographically verified' : 'No APK signing material was detected',
    details: { signaturePresent, signatureVerified: false, apkSigningBlock: info.apkSigningBlock },
  });
  const structure = makeCheck({
    kind: 'apk', stage: 'structure', status: safety.status, reasonCode: safety.reason, scope: 'zip_integrity_and_safety', target, subject,
    summary: safety.status === 'passed' ? 'APK ZIP integrity and safety checks passed' : `APK ZIP structure is ${safety.status}`,
    details: { entries: info.entries.length, unsafeEntries: safety.unsafe, duplicateEntries: safety.duplicates, collisions: safety.collisions, corruptedEntries: safety.corrupted, encryptedEntries: safety.encrypted, totalUncompressed: safety.totalUncompressed, zip64: info.zip64 },
  });
  const abis = [...new Set(info.entries.map((entry) => /^lib\/([^/]+)\//.exec(entry.name)?.[1] ?? '').filter(Boolean))].sort();
  const dependencies = makeCheck({
    kind: 'apk', stage: 'dependencies', status: 'unknown', reasonCode: 'sdk_abi_metadata_only', scope: 'metadata_only', target, subject, required: false, suffix: 'sdk_abi',
    summary: 'SDK and ABI metadata was read; no package solve or install was performed',
    details: { minSdkVersion: manifest?.minSdkVersion ?? '', targetSdkVersion: manifest?.targetSdkVersion ?? '', abis },
  });
  if (signaturePresent) warnings.push('APK signature verification remains blocked pending trusted apksigner evidence.');
  if (info.offsetDelta !== 0) warnings.push('APK ZIP uses an adjusted container offset.');
  return adapterResult([identity, structure, signature, dependencies], ['identity', 'structure'], warnings, limitations, ['trusted-apksigner', 'disposable-android-emulator']);
}
