import type { ExecutionContext, HostEvidenceHost, HostObservation, PlanExecutor } from './types.js';

export interface FakeHostBehavior {
  dependencies?: 'passed' | 'failed';
  install?: 'passed' | 'failed';
  launch?: 'passed' | 'failed';
  smoke?: 'passed' | 'failed';
  uninstall?: 'passed' | 'failed';
  signature?: 'passed' | 'failed';
  delayMs?: number;
}

export interface FakeHostHarness {
  executor: PlanExecutor;
  host: HostEvidenceHost;
  observations: HostObservation[];
  cleaned: boolean;
}

export function createFakeHost(behavior: FakeHostBehavior = {}): FakeHostHarness {
  const observations: HostObservation[] = [];
  let cleaned = false;
  let sequence = 0;
  const execute = async (_step: Parameters<PlanExecutor['execute']>[0], context: ExecutionContext): Promise<HostObservation> => {
    if (context.signal.aborted) throw new Error('cancelled');
    if (behavior.delayMs) {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(resolve, behavior.delayMs);
        context.signal.addEventListener('abort', () => {
          clearTimeout(timer);
          reject(new Error('cancelled'));
        }, { once: true });
      });
    }
    const stage = _step.stage;
    const status = stage === 'dependencies' ? behavior.dependencies ?? 'passed' : stage === 'install' ? behavior.install ?? 'passed' : stage === 'launch' ? behavior.launch ?? 'passed' : stage === 'smoke' ? behavior.smoke ?? 'passed' : stage === 'uninstall' ? behavior.uninstall ?? 'passed' : behavior.signature ?? 'passed';
    sequence += 1;
    const observation: HostObservation = {
      id: `fake:${_step.checkId}:${sequence}`,
      sequence,
      checkId: context.binding.checkId,
      stage: context.binding.stage,
      targetId: context.binding.targetId,
      subjectSha256: context.binding.subjectSha256,
      jobNonce: context.binding.jobNonce,
      tool: context.binding.tool,
      status,
      reasonCode: status === 'passed' ? 'fake_host_pass' : 'fake_host_failure',
      observedAt: new Date().toISOString(),
      summary: 'Fake host observation; not real runtime evidence',
    };
    observations.push(observation);
    return observation;
  };
  const executor: PlanExecutor = {
    execute,
    cleanup: async () => {
      cleaned = true;
    },
  };
  const host: HostEvidenceHost = {
    trusted: false,
    mode: 'fake',
    observe: async (binding) => {
      const observation = [...observations].reverse().find((candidate) => candidate.checkId === binding.checkId && candidate.stage === binding.stage && candidate.targetId === binding.targetId && candidate.subjectSha256 === binding.subjectSha256 && candidate.jobNonce === binding.jobNonce);
      if (!observation) throw new Error('No fake observation');
      return observation;
    },
  };
  return {
    executor,
    host,
    observations,
    get cleaned() { return cleaned; },
  };
}
