import { fail } from './errors.js';
import type { ArtifactReport, ExecutionContext, ExecutionGrant, HostObservation, PlanExecutor, PlanStep } from './types.js';

function bindingFor(plan: ArtifactReport, step: PlanStep): ExecutionContext['binding'] {
  const check = plan.checks.find((candidate) => candidate.id === step.checkId);
  if (!check) fail('bad_plan', 'Plan step references an unknown check');
  return { jobNonce: plan.jobNonce, targetId: step.targetId, tool: check.tool, checkId: check.id, subjectSha256: step.subjectSha256, stage: step.stage };
}

function matches(observation: HostObservation, context: ExecutionContext): boolean {
  const binding = context.binding;
  return observation.checkId === binding.checkId && observation.stage === binding.stage && observation.targetId === binding.targetId && observation.subjectSha256 === binding.subjectSha256 && observation.jobNonce === binding.jobNonce && observation.tool.name === binding.tool.name && observation.tool.version === binding.tool.version;
}

function validatePolicy(plan: ArtifactReport, grant: ExecutionGrant): void {
  const policy = grant.policy;
  if (!policy) return;
  for (const [name, value] of Object.entries({ maxBytes: policy.maxBytes, maxEntries: policy.maxEntries, maxSteps: policy.maxSteps, maxCpuMs: policy.maxCpuMs, maxMemoryBytes: policy.maxMemoryBytes, timeoutMs: policy.timeoutMs })) {
    if (value !== undefined && (!Number.isSafeInteger(value) || value < 1)) fail('bad_policy', `${name} must be a positive integer`);
  }
  if (policy.network !== undefined && policy.network !== 'none') fail('bad_policy', 'Only network=none is permitted');
  if (policy.allowedActions && policy.allowedActions.length === 0) fail('bad_policy', 'allowedActions must not be empty');
  if (policy.maxBytes !== undefined && plan.subject.bytes > policy.maxBytes) fail('policy_limit_exceeded', 'Subject exceeds the execution byte policy');
  if (policy.maxEntries !== undefined && plan.subject.fileCount !== undefined && plan.subject.fileCount > policy.maxEntries) fail('policy_limit_exceeded', 'Subject exceeds the execution entry policy');
  if (policy.maxSteps !== undefined && (plan.steps?.length ?? 0) > policy.maxSteps) fail('policy_limit_exceeded', 'Plan exceeds the execution step policy');
}

export async function runPlanSteps(plan: ArtifactReport, executor: PlanExecutor, grant: ExecutionGrant, externalSignal?: AbortSignal): Promise<HostObservation[]> {
  if (plan.type !== 'plan' || !Array.isArray(plan.steps)) fail('bad_plan', 'A verification plan is required');
  if (!grant.approvalId || !grant.sandboxId || grant.targetId !== plan.target.id || grant.subjectSha256 !== plan.subject.sha256) {
    fail('grant_mismatch', 'Execution grant must match the plan target and artifact digest');
  }
  validatePolicy(plan, grant);
  const observations: HostObservation[] = [];
  let cleanupNeeded = false;
  let lastContext: ExecutionContext | undefined;
  try {
    for (const step of plan.steps) {
      if (grant.targetId !== plan.target.id || grant.subjectSha256 !== plan.subject.sha256) fail('grant_mismatch', 'Execution grant changed target or artifact digest');
      if (grant.verifySubject && !await grant.verifySubject({ targetId: plan.target.id, sha256: plan.subject.sha256 })) fail('subject_changed_between_plan_and_run', 'Subject digest changed between plan and execution');
      if (!grant.stages.includes(step.stage)) fail('grant_mismatch', 'Execution grant does not include the requested stage');
      if (grant.policy?.allowedActions && !grant.policy.allowedActions.includes(step.action)) fail('policy_denied', `Execution action ${step.action} is not allowed`);
      if (externalSignal?.aborted) fail('cancelled', 'Execution was cancelled');
      const controller = new AbortController();
      const onAbort = (): void => controller.abort();
      externalSignal?.addEventListener('abort', onAbort, { once: true });
      const timeoutMs = grant.policy?.timeoutMs === undefined ? step.timeoutMs : Math.min(step.timeoutMs, grant.policy.timeoutMs);
      const timeout = setTimeout(() => controller.abort(), timeoutMs);
      const context: ExecutionContext = { grant, binding: bindingFor(plan, step), signal: controller.signal };
      lastContext = context;
      cleanupNeeded = true;
      try {
        const observation = await executor.execute(step, context);
        if (!matches(observation, context)) fail('binding_mismatch', 'Executor observation does not match the plan binding');
        observations.push(observation);
      } catch (error) {
        if (controller.signal.aborted) {
          if (externalSignal?.aborted) fail('cancelled', 'Execution was cancelled');
          fail('timeout', `Execution step ${step.id} timed out`);
        }
        throw error;
      } finally {
        clearTimeout(timeout);
        externalSignal?.removeEventListener('abort', onAbort);
      }
    }
    return observations;
  } finally {
    if (cleanupNeeded && lastContext && executor.cleanup) {
      await executor.cleanup(lastContext);
    }
  }
}
