import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { generateFixtures } from '../fixtures/generate.mjs';

export const cliPath = path.resolve('dist/cli.js');

export async function fixtures(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'artifactpilot-test-'));
  await generateFixtures(root);
  t.after(async () => fs.rm(root, { recursive: true, force: true }));
  return root;
}

export const fullPolicy = {
  schemaVersion: 1,
  id: 'synthetic-full-policy',
  requiredStages: ['identity', 'structure', 'dependencies', 'install', 'launch', 'smoke', 'uninstall'],
  allowNotApplicable: false,
  requireTrustedRuntime: true,
};

export function structuralPolicy(requiredStages = ['identity', 'structure']) {
  return { schemaVersion: 1, id: 'synthetic-structural-policy', requiredStages, allowNotApplicable: false, requireTrustedRuntime: true };
}

export function trustedHost(plan, behavior = {}) {
  let sequence = 0;
  return {
    trusted: true,
    mode: 'real',
    observe(binding) {
      sequence += 1;
      const status = behavior[binding.checkId] ?? behavior[binding.stage] ?? 'passed';
      return {
        id: `trusted:${binding.checkId}:${sequence}`,
        sequence,
        checkId: binding.checkId,
        stage: binding.stage,
        targetId: binding.targetId,
        subjectSha256: binding.subjectSha256,
        jobNonce: binding.jobNonce,
        tool: binding.tool,
        status,
        reasonCode: status === 'passed' ? 'trusted_host_pass' : 'trusted_host_failure',
        observedAt: new Date(Date.UTC(2026, 0, 1, 0, 0, sequence)).toISOString(),
        summary: 'Trusted synthetic host observation',
      };
    },
  };
}

export function runCli(args, input) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliPath, ...args], { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
    if (input !== undefined) child.stdin.write(input);
    child.stdin.end();
  });
}

export function jsonLines(output) {
  return output.trim().split('\n').filter(Boolean).map((line) => JSON.parse(line));
}
