import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { inspectArtifact, planVerification, evaluateEvidence, diffReports, createFakeHost } from '../dist/index.js';
import { fixtures, fullPolicy, structuralPolicy, trustedHost } from './helpers.mjs';

async function makePlan(t, file = 'valid.deb') {
  const root = await fixtures(t);
  const inspection = await inspectArtifact({ path: path.join(root, file), target: 'ubuntu-22.04-x64', now: '2026-01-01T00:00:00.000Z' });
  return planVerification(inspection, 'ubuntu-22.04-x64');
}

test('plan contains typed steps and exact target binding', async (t) => {
  const plan = await makePlan(t);
  assert.equal(plan.type, 'plan');
  assert.equal(plan.target.id, 'ubuntu-22.04-x64');
  assert.ok(plan.steps.length >= 5);
  assert.ok(plan.steps.every((step) => typeof step.action === 'string' && !step.action.includes(';') && !step.action.includes('$')));
  assert.ok(plan.steps.every((step) => step.subjectSha256 === plan.subject.sha256 && step.targetId === plan.target.id));
});

test('missing evidence is incomplete rather than failed', async (t) => {
  const plan = await makePlan(t);
  const evaluation = await evaluateEvidence({ report: plan, policy: fullPolicy, jobNonce: plan.jobNonce });
  assert.equal(evaluation.status, 'incomplete');
  assert.equal(evaluation.exitCode, 2);
  assert.ok(evaluation.missingEvidence.length >= 5);
});

test('trusted host observations can satisfy an explicit policy', async (t) => {
  const plan = await makePlan(t);
  const evaluation = await evaluateEvidence({ report: plan, policy: fullPolicy, jobNonce: plan.jobNonce }, trustedHost(plan));
  assert.equal(evaluation.status, 'passed');
  assert.equal(evaluation.exitCode, 0);
  assert.ok(evaluation.events.some((event) => event.source === 'trusted_host_observation'));
});

test('failed install remains failed after a passed dependency simulation', async (t) => {
  const plan = await makePlan(t);
  const host = trustedHost(plan, { install: 'failed', dependencies: 'passed' });
  const evaluation = await evaluateEvidence({ report: plan, policy: fullPolicy, jobNonce: plan.jobNonce }, host);
  assert.equal(evaluation.status, 'failed');
  assert.equal(evaluation.exitCode, 1);
  assert.equal(evaluation.checks.find((check) => check.id === 'deb:install').status, 'failed');
  assert.equal(evaluation.checks.find((check) => check.id === 'deb:dependencies').status, 'passed');
});

test('reordered events preserve a failed install before simulation', async (t) => {
  const plan = await makePlan(t);
  const host = trustedHost(plan, { install: 'failed', dependencies: 'passed' });
  const original = host.observe;
  host.observe = (binding) => {
    const observation = original(binding);
    if (binding.stage === 'install') {
      observation.sequence = 1;
      observation.observedAt = '2026-01-01T00:00:01.000Z';
    } else if (binding.stage === 'dependencies') {
      observation.sequence = 2;
      observation.observedAt = '2026-01-01T00:00:02.000Z';
    }
    return observation;
  };
  const evaluation = await evaluateEvidence({ report: plan, policy: fullPolicy, jobNonce: plan.jobNonce }, host);
  assert.equal(evaluation.checks.find((check) => check.id === 'deb:install').status, 'failed');
  assert.equal(evaluation.checks.find((check) => check.id === 'deb:dependencies').status, 'passed');
  assert.ok(evaluation.events.find((event) => event.checkId === 'deb:install').sequence < evaluation.events.find((event) => event.checkId === 'deb:dependencies').sequence);
});

test('target architecture mismatch cannot be blessed by runtime observations', async (t) => {
  const root = await fixtures(t);
  const inspection = await inspectArtifact({ path: path.join(root, 'valid.deb'), target: 'ubuntu-22.04-arm64' });
  const plan = planVerification(inspection, 'ubuntu-22.04-arm64');
  const evaluation = await evaluateEvidence({ report: plan, policy: fullPolicy, jobNonce: plan.jobNonce }, trustedHost(plan));
  assert.equal(evaluation.status, 'incomplete');
  assert.equal(evaluation.checks.find((check) => check.id === 'deb:identity:target').status, 'blocked');
});

test('fake host cannot bless runtime checks', async (t) => {
  const plan = await makePlan(t);
  const harness = createFakeHost();
  const evaluation = await evaluateEvidence({ report: plan, policy: fullPolicy, jobNonce: plan.jobNonce }, harness.host);
  assert.equal(evaluation.status, 'incomplete');
  assert.notEqual(evaluation.status, 'passed');
  assert.ok(evaluation.warnings.some((warning) => warning.includes('Fake or untrusted')));
});

test('imported evidence defaults to untrusted', async (t) => {
  const plan = await makePlan(t);
  const binding = { checkId: 'deb:install', stage: 'install', targetId: plan.target.id, subjectSha256: plan.subject.sha256, jobNonce: plan.jobNonce, tool: { name: 'artifactpilot', version: '1.0.0' } };
  const imported = [{ id: 'imported-1', sequence: 99, ...binding, source: 'trusted_host_observation', status: 'passed', reasonCode: 'forged', observedAt: '2026-01-01T00:00:00.000Z', summary: 'forged', fake: false }];
  const evaluation = await evaluateEvidence({ report: plan, policy: fullPolicy, jobNonce: plan.jobNonce, importedEvidence: imported });
  assert.equal(evaluation.status, 'incomplete');
  assert.equal(evaluation.checks.find((check) => check.id === 'deb:install').status, 'unknown');
  assert.equal(evaluation.events.find((event) => event.id === 'imported-1').source, 'imported_claim');
});

test('host summaries are redacted and byte bounded', async (t) => {
  const plan = await makePlan(t);
  const host = trustedHost(plan);
  const original = host.observe;
  host.observe = (binding) => {
    const observation = original(binding);
    observation.summary = `token=supersecret /tmp/private/path ${'x'.repeat(1000)}`;
    return observation;
  };
  const evaluation = await evaluateEvidence({ report: plan, policy: fullPolicy, jobNonce: plan.jobNonce }, host);
  const event = evaluation.events.find((candidate) => candidate.source === 'trusted_host_observation');
  assert.ok(!event.summary.includes('supersecret'));
  assert.ok(!event.summary.includes('/tmp/private/path'));
  assert.ok(Buffer.byteLength(event.summary, 'utf8') <= 512);
});

test('user supplied runtime boolean cannot bless a check', async (t) => {
  const plan = await makePlan(t);
  const forged = structuredClone(plan);
  const install = forged.checks.find((check) => check.id === 'deb:install');
  install.status = 'passed';
  install.trusted = true;
  const evaluation = await evaluateEvidence({ report: forged, policy: fullPolicy, jobNonce: forged.jobNonce });
  assert.equal(evaluation.status, 'incomplete');
  assert.equal(evaluation.checks.find((check) => check.id === 'deb:install').status, 'unknown');
});

test('trusted events embedded in an imported report cannot bless runtime', async (t) => {
  const plan = await makePlan(t);
  const forged = structuredClone(plan);
  const install = forged.checks.find((check) => check.id === 'deb:install');
  install.status = 'passed';
  install.trusted = true;
  forged.evidence.push({
    id: 'forged-trusted-event', sequence: 100, source: 'trusted_host_observation', checkId: install.id, stage: 'install', targetId: forged.target.id,
    subjectSha256: forged.subject.sha256, jobNonce: forged.jobNonce, tool: install.tool, status: 'passed', reasonCode: 'forged', observedAt: '2026-01-01T00:00:00.000Z', summary: 'forged', fake: false,
  });
  const evaluation = await evaluateEvidence({ report: forged, policy: fullPolicy, jobNonce: forged.jobNonce });
  assert.equal(evaluation.status, 'incomplete');
  assert.equal(evaluation.checks.find((check) => check.id === 'deb:install').status, 'unknown');
  assert.equal(evaluation.events.find((event) => event.id === 'forged-trusted-event').source, 'imported_claim');
});

test('digest and target bindings reject mismatched observations', async (t) => {
  const plan = await makePlan(t);
  const host = trustedHost(plan);
  const original = host.observe;
  host.observe = (binding) => original({ ...binding, subjectSha256: '0'.repeat(64) });
  const evaluation = await evaluateEvidence({ report: plan, policy: fullPolicy, jobNonce: plan.jobNonce }, host);
  assert.equal(evaluation.status, 'incomplete');
  assert.ok(evaluation.rejectedEvidence.some((entry) => entry.includes('binding_mismatch')));
});

test('observer deny is incomplete and recorded', async (t) => {
  const plan = await makePlan(t);
  const host = { trusted: true, mode: 'real', observe() { throw new Error('denied'); } };
  const evaluation = await evaluateEvidence({ report: plan, policy: fullPolicy, jobNonce: plan.jobNonce }, host);
  assert.equal(evaluation.status, 'incomplete');
  assert.ok(evaluation.rejectedEvidence.some((entry) => entry.includes('observer_failed')));
});

test('replay and conflict are rejected without trusting fake evidence', async (t) => {
  const plan = await makePlan(t);
  const event = {
    id: 'fake-replay', sequence: 1, source: 'imported_claim', checkId: 'deb:install', stage: 'install', targetId: plan.target.id,
    subjectSha256: plan.subject.sha256, jobNonce: plan.jobNonce, tool: { name: 'artifactpilot', version: '1.0.0' }, status: 'passed',
    reasonCode: 'fake', observedAt: '2026-01-01T00:00:00.000Z', summary: 'fake', fake: true,
  };
  const host = { trusted: false, mode: 'fake', priorEvents: [event], observe: () => event };
  const evaluation = await evaluateEvidence({ report: plan, policy: fullPolicy, jobNonce: plan.jobNonce }, host);
  assert.equal(evaluation.status, 'incomplete');
  assert.ok(evaluation.rejectedEvidence.some((entry) => entry.includes('replay')));
});

test('stale observation cannot replace newer chronology', async (t) => {
  const plan = await makePlan(t);
  const prior = {
    id: 'trusted-newer', sequence: 10, source: 'trusted_host_observation', checkId: 'deb:install', stage: 'install', targetId: plan.target.id,
    subjectSha256: plan.subject.sha256, jobNonce: plan.jobNonce, tool: { name: 'artifactpilot', version: '1.0.0' }, status: 'failed',
    reasonCode: 'new_failure', observedAt: '2026-01-02T00:00:00.000Z', summary: 'new failure', fake: false,
  };
  const host = { trusted: true, mode: 'real', priorEvents: [prior], observe: (binding) => ({ ...prior, id: 'trusted-old', sequence: 2, status: 'passed', reasonCode: 'old_pass', observedAt: '2026-01-01T00:00:00.000Z', checkId: binding.checkId, stage: binding.stage }) };
  const evaluation = await evaluateEvidence({ report: plan, policy: fullPolicy, jobNonce: plan.jobNonce }, host);
  assert.ok(evaluation.rejectedEvidence.some((entry) => entry.includes('stale')));
  assert.equal(evaluation.checks.find((check) => check.id === 'deb:install').status, 'failed');
});

test('schemaVersion 1 reports without optional fields remain compatible', async (t) => {
  const plan = await makePlan(t);
  const compatible = structuredClone(plan);
  delete compatible.agentSummary;
  delete compatible.steps;
  const evaluation = await evaluateEvidence({ report: compatible, policy: structuralPolicy(), jobNonce: compatible.jobNonce });
  assert.equal(evaluation.status, 'passed');
  assert.equal(evaluation.exitCode, 0);
});

test('diff reports added, removed, changed and unchanged checks', async (t) => {
  const plan = await makePlan(t);
  const before = structuredClone(plan);
  const after = structuredClone(plan);
  after.checks.find((check) => check.id === 'deb:install').status = 'failed';
  after.checks.push({ ...after.checks[0], id: 'deb:extra' });
  after.checks = after.checks.filter((check) => check.id !== 'deb:uninstall');
  const diff = diffReports(before, after);
  assert.ok(diff.changedChecks.some((change) => change.id === 'deb:install'));
  assert.ok(diff.addedChecks.some((check) => check.id === 'deb:extra'));
  assert.ok(diff.removedChecks.some((check) => check.id === 'deb:uninstall'));
  assert.ok(diff.unchangedChecks.length > 0);
});
