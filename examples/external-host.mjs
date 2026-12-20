import { createFakeHost, inspectArtifact, planVerification, runPlanSteps, evaluateEvidence } from '../dist/index.js';

const artifactPath = process.argv[2];
if (!artifactPath) {
  process.stderr.write('Usage: node examples/external-host.mjs <synthetic.deb>\n');
  process.exitCode = 2;
} else {
  const inspection = await inspectArtifact({ path: artifactPath, target: 'ubuntu-22.04-x64' });
  const plan = planVerification(inspection, 'ubuntu-22.04-x64');
  const harness = createFakeHost();
  const grant = {
    jobNonce: plan.jobNonce,
    targetId: plan.target.id,
    subjectSha256: plan.subject.sha256,
    approvalId: 'example-approval',
    sandboxId: 'fake-sandbox',
    stages: ['dependencies', 'install', 'launch', 'smoke', 'uninstall'],
    policy: {
      maxBytes: 64 * 1024 * 1024,
      maxSteps: 16,
      timeoutMs: 30000,
      allowedActions: ['simulate_dependencies', 'install', 'launch', 'smoke', 'uninstall'],
      network: 'none',
    },
  };
  await runPlanSteps(plan, harness.executor, grant);
  const evaluation = await evaluateEvidence({
    report: plan,
    jobNonce: plan.jobNonce,
    policy: {
      schemaVersion: 1,
      id: 'example-policy',
      requiredStages: ['identity', 'structure', 'dependencies', 'install', 'launch', 'smoke', 'uninstall'],
      allowNotApplicable: false,
      requireTrustedRuntime: true,
    },
  }, harness.host);
  process.stdout.write(`${JSON.stringify({ evaluation, fakeHostIsRealEvidence: false })}\n`);
}
