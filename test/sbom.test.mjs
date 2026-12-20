import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { createSbom, inspectArtifact } from '../dist/index.js';
import { fixtures, runCli } from './helpers.mjs';

test('SBOM contains CycloneDX root, dependencies and deterministic metadata', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact({ path: path.join(root, 'valid.deb'), sourceDateEpoch: 0 });
  const sbom = createSbom(report);
  assert.equal(sbom.bomFormat, 'CycloneDX');
  assert.equal(sbom.specVersion, '1.6');
  assert.equal(sbom.metadata.timestamp, '1970-01-01T00:00:00.000Z');
  assert.equal(sbom.components[0]['bom-ref'], report.subject.sha256);
  assert.ok(sbom.components.some((component) => component.name === 'libc6'));
  assert.ok(sbom.components.some((component) => component.name === 'libexample'));
  assert.deepEqual(createSbom(report), sbom);
});

test('SBOM CLI emits machine-readable JSON', async (t) => {
  const root = await fixtures(t);
  const result = await runCli(['sbom', path.join(root, 'valid.deb'), '--source-date-epoch', '0']);
  assert.equal(result.code, 0);
  const sbom = JSON.parse(result.stdout);
  assert.equal(sbom.bomFormat, 'CycloneDX');
  assert.equal(sbom.metadata.timestamp, '1970-01-01T00:00:00.000Z');
});

test('SOURCE_DATE_EPOCH makes inspection reports reproducible', async (t) => {
  const root = await fixtures(t);
  const options = { path: path.join(root, 'valid.deb'), sourceDateEpoch: 0 };
  const first = await inspectArtifact(options);
  const second = await inspectArtifact({ ...options, now: '2030-01-01T00:00:00.000Z' });
  assert.deepEqual(first, second);
});

test('invalid SOURCE_DATE_EPOCH is rejected explicitly', async (t) => {
  const root = await fixtures(t);
  await assert.rejects(inspectArtifact({ path: path.join(root, 'valid.deb'), sourceDateEpoch: -1 }), /SOURCE_DATE_EPOCH/);
});
