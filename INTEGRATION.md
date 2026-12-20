# External host integration

An external host owns execution and trusted observations. ArtifactPilot owns inspection, typed plans, binding validation, and evaluation.

1. Inspect the exact artifact and choose an explicit target.
2. Create a plan and an explicit acceptance policy.
3. Obtain a host grant with approval id, sandbox id, target id, subject SHA-256, job nonce, and allowed stages.
4. Pass a `PlanExecutor` to `runPlanSteps`. The executor must enforce disposable isolation and bounded stages.
5. Return host observations through a separate `HostEvidenceHost.observe` callback. Set `trusted: true` only for a genuinely trusted host; fake hosts must remain untrusted.
6. Evaluate with the same report job nonce and policy.

```js
import {
  inspectArtifact,
  planVerification,
  evaluateEvidence,
  runPlanSteps,
} from 'artifactpilot';

export async function verify({ artifactPath, executor, approval }) {
  const inspection = await inspectArtifact({ path: artifactPath, target: 'ubuntu-22.04-x64' });
  const plan = planVerification(inspection, 'ubuntu-22.04-x64');
  const grant = {
    jobNonce: plan.jobNonce,
    targetId: plan.target.id,
    subjectSha256: plan.subject.sha256,
    approvalId: approval.id,
    sandboxId: approval.sandboxId,
    stages: ['dependencies', 'install', 'launch', 'smoke', 'uninstall'],
  };
  const observations = await runPlanSteps(plan, executor, grant);
  const host = {
    trusted: true,
    mode: 'real',
    observe: async (binding) => {
      const observation = observations.find((candidate) =>
        candidate.checkId === binding.checkId &&
        candidate.stage === binding.stage &&
        candidate.targetId === binding.targetId &&
        candidate.subjectSha256 === binding.subjectSha256 &&
        candidate.jobNonce === binding.jobNonce);
      if (!observation) throw new Error('Missing trusted observation');
      return observation;
    },
  };
  return evaluateEvidence({
    report: plan,
    jobNonce: plan.jobNonce,
    policy: {
      schemaVersion: 1,
      id: 'external-host-policy',
      requiredStages: ['identity', 'structure', 'dependencies', 'install', 'launch', 'smoke', 'uninstall'],
      allowNotApplicable: false,
      requireTrustedRuntime: true,
    },
  }, host);
}
```

The executor is intentionally not implemented by ArtifactPilot. The included `createFakeHost` is useful for tests but must not be marked `trusted: true` for a real acceptance decision. See `examples/external-host.mjs` for a runnable fake-host adapter demonstration.
