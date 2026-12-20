import fs from 'node:fs/promises';
import path from 'node:path';
import { fail } from '../errors.js';
import { readChangedSafe } from '../subject.js';
import { sha256 } from '../utils/crypto.js';
import { collisionKey, normalizeRelativePath, safeArchivePath } from '../utils/paths.js';
import { extractReferences, resolveReference } from '../utils/references.js';
import { makeCheck } from '../report.js';
import type { AdapterInput, AdapterResult, WebFile } from './types.js';
import { adapterResult } from './types.js';
import { ensureDeadline } from '../utils/deadline.js';

interface WebTree {
  subject: import('../types.js').Subject;
  files: WebFile[];
  unsafe: string[];
}

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

export async function loadWebDirectory(directoryPath: string, maxBytes: number, deadline?: number): Promise<WebTree> {
  const root = path.resolve(directoryPath);
  const rootStat = await fs.lstat(root);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    fail('unsafe_subject', 'Web subject root must be a real directory');
  }
  const files: WebFile[] = [];
  const unsafe: string[] = [];
  let total = 0;
  const walk = async (relativeDirectory: string): Promise<void> => {
    const absoluteDirectory = path.join(root, relativeDirectory);
    const entries = await fs.readdir(absoluteDirectory, { withFileTypes: true });
    entries.sort((left, right) => compareText(left.name, right.name));
    for (const entry of entries) {
      ensureDeadline(deadline);
      const relative = relativeDirectory ? `${relativeDirectory}/${entry.name}` : entry.name;
      const absolute = path.join(root, relative);
      const stat = await fs.lstat(absolute);
      if (stat.isSymbolicLink() || (!stat.isFile() && !stat.isDirectory())) {
        unsafe.push(relative);
        continue;
      }
      if (stat.isDirectory()) {
        await walk(relative);
        continue;
      }
      if (total + stat.size > maxBytes || stat.size > maxBytes) {
        fail('limit_exceeded', 'Web tree exceeds the configured byte limit');
      }
      const { data } = await readChangedSafe(absolute, maxBytes);
      total += data.byteLength;
      files.push({ path: relative, data, sha256: sha256(data) });
    }
  };
  await walk('');
  files.sort((left, right) => compareText(left.path, right.path));
  const digestInput = files.map((file) => `${file.path}\0${file.data.byteLength}\0${file.sha256}\n`).join('');
  const treeDigest = sha256(digestInput);
  const subject: import('../types.js').Subject = {
    path: normalizeRelativePath(directoryPath),
    kind: 'web',
    bytes: total,
    sha256: treeDigest,
    treeSha256: treeDigest,
    fileCount: files.length,
  };
  return { subject, files, unsafe };
}

function webReferences(files: WebFile[], deadline?: number): { missing: string[]; invalid: string[]; remoteCount: number } {
  const names = new Set(files.map((file) => file.path));
  const missing: string[] = [];
  const invalid: string[] = [];
  let remoteCount = 0;
  const textExtensions = /\.(?:html?|css|js|mjs|cjs|svg|xml)$/i;
  for (const file of files) {
    ensureDeadline(deadline);
    if (!textExtensions.test(file.path) || file.data.byteLength > 2 * 1024 * 1024) continue;
    const references = extractReferences(file.data);
    remoteCount += references.remote.length;
    for (const reference of references.local) {
      const resolved = resolveReference(file.path, reference);
      if (!resolved) {
        invalid.push(`${file.path}: ${reference}`);
      } else if (!names.has(resolved)) {
        missing.push(`${file.path}: ${resolved}`);
      }
    }
  }
  return { missing: [...new Set(missing)].sort(), invalid: [...new Set(invalid)].sort(), remoteCount };
}

export async function inspectWeb(input: AdapterInput): Promise<AdapterResult> {
  const { subject, target } = input;
  const files = input.webFiles ?? [];
  const unsafe = input.webUnsafe ?? [];
  const limitations = [
    'No project JavaScript is executed by the inspector.',
    'Remote URLs are counted but never followed.',
    'A browser smoke plan requires a separate private offline loopback host grant.',
  ];
  const names = new Set(files.map((file) => file.path));
  const collisions: string[] = [];
  const collisionSeen = new Map<string, string>();
  for (const file of files) {
    ensureDeadline(input.deadline);
    const safe = safeArchivePath(file.path);
    const key = collisionKey(safe.normalized);
    const previous = collisionSeen.get(key);
    if (previous && previous !== file.path) collisions.push(`${previous} <> ${file.path}`);
    collisionSeen.set(key, file.path);
  }
  const references = webReferences(files, input.deadline);
  const indexPresent = names.has('index.html');
  const identity = makeCheck({
    kind: 'web', stage: 'identity', status: 'passed', reasonCode: 'web_tree_hashed', scope: 'deterministic_static_tree', target, subject,
    summary: `Web tree with ${files.length} files`,
    details: { fileCount: files.length, treeSha256: subject.treeSha256 ?? subject.sha256, indexPresent, files: files.map((file) => ({ path: file.path, bytes: file.data.byteLength, sha256: file.sha256 })) },
  });
  const failed = unsafe.length > 0 || collisions.length > 0 || references.missing.length > 0 || references.invalid.length > 0 || !indexPresent;
  const reason = unsafe.length > 0 ? 'unsafe_web_tree_entries' : collisions.length > 0 ? 'case_unicode_collisions' : references.invalid.length > 0 ? 'unsafe_web_references' : references.missing.length > 0 ? 'missing_web_references' : !indexPresent ? 'missing_index' : 'valid_static_web_tree';
  const structure = makeCheck({
    kind: 'web', stage: 'structure', status: failed ? 'failed' : 'passed', reasonCode: reason, scope: 'static_references_and_tree_safety', target, subject,
    summary: failed ? 'Static web tree has safety or reference failures' : 'Static web tree and local references are valid',
    details: { unsafeEntries: unsafe, collisions, missingReferences: references.missing, invalidReferences: references.invalid, remoteReferenceCount: references.remoteCount },
  });
  const dependencies = makeCheck({
    kind: 'web', stage: 'dependencies', status: 'unknown', reasonCode: 'static_assets_only', scope: 'metadata_only', target, subject, required: false,
    summary: 'Static assets were hashed; no browser or dependency execution was performed',
  });
  const warnings = references.remoteCount > 0 ? [`${references.remoteCount} remote reference(s) were not followed.`] : [];
  return adapterResult([identity, structure, dependencies], ['identity', 'structure'], warnings, limitations, ['offline-browser']);
}
