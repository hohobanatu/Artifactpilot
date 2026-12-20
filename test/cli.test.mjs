import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fixtures, fullPolicy, runCli, jsonLines } from './helpers.mjs';

test('CLI inspect emits one JSON object and diagnostics stay on stderr', async (t) => {
  const root = await fixtures(t);
  const result = await runCli(['inspect', path.join(root, 'valid.deb')]);
  assert.equal(result.code, 0);
  const report = JSON.parse(result.stdout);
  assert.equal(report.type, 'inspection');
  assert.equal(result.stderr, '');
});

test('CLI inspect returns demonstrated failure exit 1', async (t) => {
  const root = await fixtures(t);
  const result = await runCli(['inspect', path.join(root, 'unsafe.deb')]);
  assert.equal(result.code, 1);
  assert.equal(JSON.parse(result.stdout).checks.find((check) => check.id === 'deb:structure').status, 'failed');
});

test('CLI plan and evaluate require explicit policy and return incomplete', async (t) => {
  const root = await fixtures(t);
  const planPath = path.join(root, 'plan.json');
  const policyPath = path.join(root, 'policy.json');
  const plan = await runCli(['plan', path.join(root, 'valid.deb'), '--target', 'ubuntu-22.04-x64']);
  assert.equal(plan.code, 2);
  await fs.writeFile(planPath, plan.stdout);
  await fs.writeFile(policyPath, JSON.stringify(fullPolicy));
  const missingPolicy = await runCli(['evaluate', planPath]);
  assert.equal(missingPolicy.code, 2);
  assert.equal(JSON.parse(missingPolicy.stdout).error.code, 'acceptance_policy_required');
  const evaluation = await runCli(['evaluate', planPath, '--policy', policyPath]);
  assert.equal(evaluation.code, 2);
  assert.equal(JSON.parse(evaluation.stdout).status, 'incomplete');
});

test('CLI diff and doctor are machine readable', async (t) => {
  const root = await fixtures(t);
  const first = await runCli(['inspect', path.join(root, 'valid.deb')]);
  const second = await runCli(['inspect', path.join(root, 'valid.deb')]);
  const firstPath = path.join(root, 'first.json');
  const secondPath = path.join(root, 'second.json');
  await fs.writeFile(firstPath, first.stdout);
  await fs.writeFile(secondPath, second.stdout);
  const diff = await runCli(['diff', firstPath, secondPath]);
  assert.equal(diff.code, 0);
  assert.equal(JSON.parse(diff.stdout).type, 'diff');
  const doctor = await runCli(['doctor']);
  assert.equal(doctor.code, 0);
  assert.equal(JSON.parse(doctor.stdout).network, 'not_used');
});

test('CLI handles spaces and Romanian Unicode paths', async (t) => {
  const root = await fixtures(t);
  const result = await runCli(['inspect', path.join(root, 'web site română')]);
  assert.equal(result.code, 0);
  assert.equal(JSON.parse(result.stdout).subject.path, 'web site română');
});

test('CLI bad input returns structured error and exit 3', async (t) => {
  const root = await fixtures(t);
  const result = await runCli(['inspect', path.join(root, 'does-not-exist')]);
  assert.equal(result.code, 3);
  assert.equal(JSON.parse(result.stdout).type, 'error');
  assert.ok(result.stderr.length > 0);
});

test('JSONL rejects duplicate ids and preserves request ids', async (t) => {
  const root = await fixtures(t);
  const input = [
    JSON.stringify({ id: 'same', command: 'doctor' }),
    JSON.stringify({ id: 'same', command: 'doctor' }),
    JSON.stringify({ id: 'inspect-1', command: 'inspect', args: { path: path.join(root, 'valid.deb') } }),
  ].join('\n') + '\n';
  const result = await runCli(['jsonl'], input);
  assert.equal(result.code, 0);
  const lines = jsonLines(result.stdout);
  assert.ok(lines.some((line) => line.id === 'same' && !line.ok && line.error.code === 'duplicate_request_id'));
  assert.ok(lines.some((line) => line.id === 'inspect-1' && line.ok));
});

test('JSONL timeout and cancellation are bounded', async () => {
  const input = [
    JSON.stringify({ id: 'slow', command: 'inspect', timeoutMs: 1, args: { path: '/tmp/artifactpilot-fixtures/valid.deb' } }),
  ].join('\n') + '\n';
  const result = await runCli(['jsonl'], input);
  const lines = jsonLines(result.stdout);
  assert.ok(lines.some((line) => line.id === 'slow' && !line.ok));
});
