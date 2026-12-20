import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { inspectArtifact } from '../dist/index.js';
import { fixtures } from './helpers.mjs';

test('malformed ELF section offsets produce a report instead of an exception', async (t) => {
  const root = await fixtures(t);
  const data = await fs.readFile(path.join(root, 'valid.AppImage'));
  data.writeUInt32LE(0xfffffff0, 40);
  const candidate = path.join(root, 'malformed.AppImage');
  await fs.writeFile(candidate, data);
  const report = await inspectArtifact(candidate);
  assert.equal(report.subject.kind, 'appimage');
  assert.equal(report.checks.find((check) => check.id === 'appimage:identity').status, 'failed');
});

test('stable canonical serialization handles undefined values', async () => {
  const { stableStringify } = await import('../dist/utils/crypto.js');
  assert.equal(stableStringify({ value: undefined }), '{"value":null}');
});
