import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { inspectArtifact, planVerification, createFakeHost, runPlanSteps } from '../dist/index.js';
import { fixtures } from './helpers.mjs';

async function plan(t) {
  const root = await fixtures(t);
  const inspection = await inspectArtifact({ path: path.join(root, 'valid.deb'), target: 'ubuntu-22.04-x64' });
  return planVerification(inspection, 'ubuntu-22.04-x64');
}

function grant(plan, overrides = {}) {
  return { jobNonce: plan.jobNonce, targetId: plan.target.id, subjectSha256: plan.subject.sha256, approvalId: 'approval', sandboxId: 'fake', stages: ['identity', 'structure', 'dependencies', 'install', 'launch', 'smoke', 'uninstall'], ...overrides };
}

test('executor requires a matching explicit grant', async (t) => {
  const verification = await plan(t);
  const harness = createFakeHost();
  await assert.rejects(runPlanSteps(verification, harness.executor, grant(verification, { subjectSha256: '0'.repeat(64) })), /grant/);
});

test('executor rejects a subject change between plan and run', async (t) => {
  const verification = await plan(t);
  const harness = createFakeHost();
  await assert.rejects(runPlanSteps(verification, harness.executor, grant(verification, { verifySubject: () => false })), /Subject digest changed/);
});

test('executor policy denies actions and excessive resources', async (t) => {
  const verification = await plan(t);
  const harness = createFakeHost();
  await assert.rejects(runPlanSteps(verification, harness.executor, grant(verification, { policy: { allowedActions: ['install'] } })), (error) => error.code === 'policy_denied');
  await assert.rejects(runPlanSteps(verification, harness.executor, grant(verification, { policy: { maxBytes: 1 } })), (error) => error.code === 'policy_limit_exceeded');
  await assert.rejects(runPlanSteps(verification, harness.executor, grant(verification, { policy: { network: 'allowed' } })), (error) => error.code === 'bad_policy');
});

test('fake executor produces bound observations and cleanup', async (t) => {
  const verification = await plan(t);
  const harness = createFakeHost();
  const observations = await runPlanSteps(verification, harness.executor, grant(verification));
  assert.equal(observations.length, verification.steps.length);
  assert.ok(observations.every((observation) => observation.jobNonce === verification.jobNonce));
  assert.equal(harness.cleaned, true);
});

test('timeout stops execution and invokes cleanup', async (t) => {
  const verification = await plan(t);
  const harness = createFakeHost({ delayMs: 100 });
  verification.steps[0].timeoutMs = 5;
  await assert.rejects(runPlanSteps(verification, harness.executor, grant(verification)), /timed out/);
  assert.equal(harness.cleaned, true);
});

test('cancellation stops execution and invokes cleanup', async (t) => {
  const verification = await plan(t);
  const harness = createFakeHost({ delayMs: 100 });
  const controller = new AbortController();
  setTimeout(() => controller.abort(), 5);
  await assert.rejects(runPlanSteps(verification, harness.executor, grant(verification), controller.signal), /cancelled/);
  assert.equal(harness.cleaned, true);
});
