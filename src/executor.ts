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

export async function runPlanSteps(plan: ArtifactReport, executor: PlanExecutor, grant: ExecutionGrant, externalSignal?: AbortSignal): Promise<HostObservation[]> {
  if (plan.type !== 'plan' || !Array.isArray(plan.steps)) fail('bad_plan', 'A verification plan is required');
  if (!grant.approvalId || !grant.sandboxId || grant.targetId !== plan.target.id || grant.subjectSha256 !== plan.subject.sha256) {
    fail('grant_mismatch', 'Execution grant must match the plan target and artifact digest');
  }
  const observations: HostObservation[] = [];
  let cleanupNeeded = false;
  let lastContext: ExecutionContext | undefined;
  try {
    for (const step of plan.steps) {
      if (grant.targetId !== plan.target.id || grant.subjectSha256 !== plan.subject.sha256) fail('grant_mismatch', 'Execution grant changed target or artifact digest');
      if (grant.verifySubject && !await grant.verifySubject({ targetId: plan.target.id, sha256: plan.subject.sha256 })) fail('subject_changed_between_plan_and_run', 'Subject digest changed between plan and execution');
      if (!grant.stages.includes(step.stage)) fail('grant_mismatch', 'Execution grant does not include the requested stage');
      if (externalSignal?.aborted) fail('cancelled', 'Execution was cancelled');
      const controller = new AbortController();
      const onAbort = (): void => controller.abort();
      externalSignal?.addEventListener('abort', onAbort, { once: true });
      const timeout = setTimeout(() => controller.abort(), step.timeoutMs);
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
