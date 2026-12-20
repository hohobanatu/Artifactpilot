import test from 'node:test';
import assert from 'node:assert/strict';
import { serializeAgentSummary } from '../dist/index.js';

const report = {
  checks: [
    { id: 'deb:install', stage: 'install', status: 'failed', reasonCode: 'install_failed' },
    { id: 'deb:launch', stage: 'launch', status: 'unknown', reasonCode: 'missing_evidence' },
  ],
  warnings: ['warning Ă Â Î Ș Ț'],
  remediation: ['remediază blocarea'],
};

test('agent summary respects UTF-8 byte budget and remains valid JSON', () => {
  for (const budget of [2, 16, 32, 64, 128, 256]) {
    const serialized = serializeAgentSummary(report, budget);
    assert.ok(Buffer.byteLength(serialized, 'utf8') <= budget, `${budget}: ${serialized}`);
    assert.doesNotThrow(() => JSON.parse(serialized));
  }
});

test('agent summary is deterministic and prioritizes blockers', () => {
  const first = serializeAgentSummary(report, 256);
  const second = serializeAgentSummary(report, 256);
  assert.equal(first, second);
  assert.ok(first.includes('deb:install'));
});
