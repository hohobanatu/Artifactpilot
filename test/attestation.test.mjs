import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { generateKeyPairSync, sign } from 'node:crypto';
import { dssePae, inspectArtifact, verifyAttestation } from '../dist/index.js';
import { fixtures, runCli } from './helpers.mjs';

function signedFixture(report) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const payloadType = 'application/vnd.in-toto+json';
  const statement = {
    _type: 'https://in-toto.io/Statement/v1',
    subject: [{ name: report.subject.path, digest: { sha256: report.subject.sha256 } }],
    predicateType: 'https://slsa.dev/provenance/v1',
    predicate: { buildDefinition: { builder: { id: 'https://builder.example/synthetic' } } },
  };
  const payload = Buffer.from(JSON.stringify(statement));
  const signature = sign(null, dssePae(payloadType, payload), privateKey).toString('base64');
  const envelope = { payload: payload.toString('base64'), payloadType, signatures: [{ keyid: 'synthetic-key', sig: signature }] };
  const anchor = { keyid: 'synthetic-key', publicKey: publicKey.export({ type: 'spki', format: 'pem' }) };
  return { envelope, anchor };
}

test('valid DSSE SLSA provenance verifies offline', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact(path.join(root, 'valid.deb'));
  const { envelope, anchor } = signedFixture(report);
  const result = verifyAttestation({ envelope, subject: report.subject, trustAnchors: [anchor] });
  assert.equal(result.status, 'passed');
  assert.equal(result.exitCode, 0);
  assert.deepEqual(result.verifiedKeyIds, ['synthetic-key']);
  assert.equal(result.predicateType, 'https://slsa.dev/provenance/v1');
});

test('tampered signatures and wrong subjects fail closed', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact(path.join(root, 'valid.deb'));
  const { envelope, anchor } = signedFixture(report);
  const tampered = structuredClone(envelope);
  const signature = Buffer.from(tampered.signatures[0].sig, 'base64');
  signature[0] ^= 1;
  tampered.signatures[0].sig = signature.toString('base64');
  const badSignature = verifyAttestation({ envelope: tampered, subject: report.subject, trustAnchors: [anchor] });
  assert.equal(badSignature.status, 'failed');
  assert.equal(badSignature.errorCode, 'signature_verification_failed');
  const wrongSubject = verifyAttestation({ envelope, subject: { sha256: '0'.repeat(64) }, trustAnchors: [anchor] });
  assert.equal(wrongSubject.errorCode, 'subject_mismatch');
});

test('predicate allowlist and missing trust anchors are enforced', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact(path.join(root, 'valid.deb'));
  const { envelope, anchor } = signedFixture(report);
  const wrongPredicate = verifyAttestation({ envelope, subject: report.subject, trustAnchors: [anchor], allowedPredicateTypes: ['https://example.invalid/other'] });
  assert.equal(wrongPredicate.errorCode, 'predicate_not_allowed');
  const missingAnchors = verifyAttestation({ envelope, subject: report.subject, trustAnchors: [] });
  assert.equal(missingAnchors.status, 'incomplete');
  assert.equal(missingAnchors.errorCode, 'trust_anchors_required');
});

test('attestation CLI verifies a public-key trust anchor', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact(path.join(root, 'valid.deb'));
  const { envelope, anchor } = signedFixture(report);
  const reportPath = path.join(root, 'report.json');
  const envelopePath = path.join(root, 'envelope.json');
  const anchorPath = path.join(root, 'anchor.json');
  await fs.writeFile(reportPath, JSON.stringify(report));
  await fs.writeFile(envelopePath, JSON.stringify(envelope));
  await fs.writeFile(anchorPath, JSON.stringify(anchor));
  const result = await runCli(['verify-attestation', envelopePath, '--report', reportPath, '--anchor', anchorPath]);
  assert.equal(result.code, 0);
  assert.equal(JSON.parse(result.stdout).status, 'passed');
});
