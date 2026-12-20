import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { inspectArtifact } from '../dist/index.js';
import { fixtures } from './helpers.mjs';

test('DEB valid metadata, hashes and maintainer script presence', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact({ path: path.join(root, 'valid.deb'), now: '2026-01-01T00:00:00.000Z' });
  assert.equal(report.subject.kind, 'deb');
  assert.match(report.subject.sha256, /^[0-9a-f]{64}$/);
  const identity = report.checks.find((check) => check.id === 'deb:identity');
  assert.equal(identity.status, 'passed');
  assert.equal(identity.details.package, 'synthetic-hello');
  assert.deepEqual(identity.details.maintainerScripts, ['postinst']);
  assert.deepEqual(identity.details.glibcVersions, ['GLIBC_2.35']);
  assert.equal(report.checks.find((check) => check.id === 'deb:structure').status, 'passed');
  assert.equal(report.checks.find((check) => check.id === 'deb:dependencies').status, 'unknown');
});

test('DEB unsafe entries are demonstrated failures', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact(path.join(root, 'unsafe.deb'));
  assert.equal(report.checks.find((check) => check.id === 'deb:structure').status, 'failed');
  assert.equal(report.checks.find((check) => check.id === 'deb:structure').reasonCode, 'unsafe_data_archive_entries');
});

test('DEB partial reads fail as invalid input artifacts', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact(path.join(root, 'partial.deb'));
  assert.equal(report.checks.find((check) => check.id === 'deb:identity').status, 'failed');
  assert.equal(report.checks.find((check) => check.id === 'deb:structure').status, 'failed');
});

test('DEB missing metadata differs from unsupported compression', async (t) => {
  const root = await fixtures(t);
  const missing = await inspectArtifact(path.join(root, 'missing-control.deb'));
  const xz = await inspectArtifact(path.join(root, 'xz.deb'));
  assert.equal(missing.checks.find((check) => check.id === 'deb:structure').status, 'failed');
  assert.equal(xz.checks.find((check) => check.id === 'deb:structure').status, 'blocked');
  assert.equal(xz.checks.find((check) => check.id === 'deb:structure').reasonCode, 'unsupported_compression');
});

test('APK valid manifest, ABI and unsigned signature presence', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact(path.join(root, 'valid.apk'));
  assert.equal(report.checks.find((check) => check.id === 'apk:identity').status, 'passed');
  assert.equal(report.checks.find((check) => check.id === 'apk:identity').details.package, 'ro.example.synthetic');
  assert.deepEqual(report.checks.find((check) => check.id === 'apk:dependencies:sdk_abi').details.abis, ['arm64-v8a']);
  assert.equal(report.checks.find((check) => check.id === 'apk:structure:signature').reasonCode, 'no_signature_present');
});

test('APK binary Android manifest metadata is readable', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact(path.join(root, 'binary-manifest.apk'));
  const identity = report.checks.find((check) => check.id === 'apk:identity');
  assert.equal(identity.status, 'passed');
  assert.equal(identity.details.package, 'ro.example.binary');
  assert.equal(identity.details.manifestFormat, 'binary_xml');
  assert.equal(identity.details.minSdkVersion, '23');
});

test('APK signature presence is blocked pending trusted verification', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact(path.join(root, 'signed.apk'));
  const signature = report.checks.find((check) => check.id === 'apk:structure:signature');
  assert.equal(signature.status, 'blocked');
  assert.equal(signature.details.signatureVerified, false);
});

test('APK unsafe, duplicate, collision and CRC cases', async (t) => {
  const root = await fixtures(t);
  const expected = new Map([
    ['unsafe.apk', 'unsafe_zip_entries'],
    ['duplicate.apk', 'duplicate_zip_entries'],
    ['collision.apk', 'case_unicode_collisions'],
    ['corrupt.apk', 'crc_mismatch'],
  ]);
  for (const [file, reason] of expected) {
    const report = await inspectArtifact(path.join(root, file));
    assert.equal(report.checks.find((check) => check.id === 'apk:structure').reasonCode, reason, file);
    assert.equal(report.checks.find((check) => check.id === 'apk:structure').status, 'failed', file);
  }
});

test('APK encrypted and unsupported compression are blocked', async (t) => {
  const root = await fixtures(t);
  for (const file of ['encrypted.apk', 'unsupported.apk']) {
    const report = await inspectArtifact(path.join(root, file));
    assert.equal(report.checks.find((check) => check.id === 'apk:structure').status, 'blocked', file);
  }
});

test('PE valid and signed presence without execution', async (t) => {
  const root = await fixtures(t);
  const valid = await inspectArtifact(path.join(root, 'valid.exe'));
  const signed = await inspectArtifact(path.join(root, 'signed.exe'));
  assert.equal(valid.checks.find((check) => check.id === 'exe:identity').details.machine, 'x64');
  assert.equal(valid.checks.find((check) => check.id === 'exe:structure:signature').status, 'passed');
  assert.equal(signed.checks.find((check) => check.id === 'exe:structure:signature').status, 'blocked');
  assert.equal(signed.checks.find((check) => check.id === 'exe:structure:signature').details.signatureVerified, false);
});

test('PE truncated and misleading inputs fail explicitly', async (t) => {
  const root = await fixtures(t);
  for (const file of ['truncated.exe', 'invalid.exe']) {
    const report = await inspectArtifact(path.join(root, file));
    assert.equal(report.checks.find((check) => check.id === 'exe:identity').status, 'failed', file);
  }
});

test('AppImage separates filesystem indicator and extraction limitations', async (t) => {
  const root = await fixtures(t);
  const valid = await inspectArtifact(path.join(root, 'valid.AppImage'));
  const missing = await inspectArtifact(path.join(root, 'no-indicator.AppImage'));
  assert.equal(valid.checks.find((check) => check.id === 'appimage:structure').status, 'passed');
  assert.equal(missing.checks.find((check) => check.id === 'appimage:structure').status, 'blocked');
  assert.ok(valid.limitations.some((line) => line.includes('--appimage-extract')));
});

test('ZIP integrity and Unicode names', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact(path.join(root, 'valid.zip'));
  assert.equal(report.checks.find((check) => check.id === 'zip:structure').status, 'passed');
  assert.equal(report.checks.find((check) => check.id === 'zip:identity').details.entries, 2);
});

test('ZIP64 directory and entry sizes are supported', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact(path.join(root, 'zip64.zip'));
  assert.equal(report.checks.find((check) => check.id === 'zip:structure').status, 'passed');
  assert.equal(report.checks.find((check) => check.id === 'zip:identity').details.zip64, true);
});

test('ZIP unsafe, duplicate, collision and corrupt cases', async (t) => {
  const root = await fixtures(t);
  const expected = new Map([
    ['unsafe.zip', 'unsafe_zip_entries'],
    ['duplicate.zip', 'duplicate_zip_entries'],
    ['collision.zip', 'case_unicode_collisions'],
    ['corrupt.zip', 'crc_mismatch'],
  ]);
  for (const [file, reason] of expected) {
    const report = await inspectArtifact(path.join(root, file));
    assert.equal(report.checks.find((check) => check.id === 'zip:structure').reasonCode, reason, file);
  }
});

test('ZIP bombs and unsupported entries are bounded', async (t) => {
  const root = await fixtures(t);
  for (const file of ['bomb.zip', 'encrypted.zip', 'unsupported.zip']) {
    const report = await inspectArtifact(path.join(root, file));
    assert.equal(report.checks.find((check) => check.id === 'zip:structure').status, 'blocked', file);
  }
});

test('Packaged web references and missing references', async (t) => {
  const root = await fixtures(t);
  const valid = await inspectArtifact(path.join(root, 'web-package.zip'));
  const missing = await inspectArtifact(path.join(root, 'web-missing.zip'));
  assert.equal(valid.checks.find((check) => check.id === 'zip:structure:web').status, 'passed');
  assert.equal(missing.checks.find((check) => check.id === 'zip:structure:web').reasonCode, 'missing_web_references');
});

test('Web directory digest, Unicode path and missing references', async (t) => {
  const root = await fixtures(t);
  const valid = await inspectArtifact(path.join(root, 'web site română'));
  const broken = await inspectArtifact(path.join(root, 'web broken'));
  assert.equal(valid.subject.kind, 'web');
  assert.equal(valid.subject.path, 'web site română');
  assert.equal(valid.subject.sha256, valid.subject.treeSha256);
  assert.equal(valid.checks.find((check) => check.id === 'web:structure').status, 'passed');
  assert.equal(broken.checks.find((check) => check.id === 'web:structure').status, 'failed');
  assert.ok(broken.checks.find((check) => check.id === 'web:structure').details.missingReferences.length > 0);
  assert.ok(!JSON.stringify(valid).includes(root));
});

test('Unknown formats are blocked rather than passed', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact(path.join(root, 'unknown.bin'));
  assert.equal(report.subject.kind, 'unknown');
  assert.equal(report.checks.find((check) => check.id === 'unknown:structure').status, 'blocked');
});
