import { fail } from './errors.js';
import { serializeAgentSummary } from './summary.js';
import { shortId } from './utils/crypto.js';
import type { ArtifactReport, Check, CheckStage, EvidenceEvent, EvidenceRef, EvidenceSource, Subject, Target, Tool } from './types.js';

export const ARTIFACTPILOT_TOOL: Tool = { name: 'artifactpilot', version: '1.0.0' };

export const allStages: CheckStage[] = ['identity', 'structure', 'dependencies', 'install', 'launch', 'smoke', 'uninstall'];

export function checkId(kind: string, stage: CheckStage, suffix = ''): string {
  return `${kind}:${stage}${suffix ? `:${suffix}` : ''}`;
}

export function makeCheck(input: {
  kind: string;
  stage: CheckStage;
  status: Check['status'];
  reasonCode: string;
  scope: string;
  target: Target;
  subject: Subject;
  required?: boolean;
  trusted?: boolean;
  summary: string;
  details?: Record<string, unknown>;
  suffix?: string;
}): Check {
  const id = checkId(input.kind, input.stage, input.suffix);
  const source: EvidenceSource = 'local_inspection';
  const ref: EvidenceRef = { id: `local:${id}:${input.subject.sha256.slice(0, 16)}`, source };
  return {
    id,
    stage: input.stage,
    status: input.status,
    reasonCode: input.reasonCode,
    scope: input.scope,
    tool: ARTIFACTPILOT_TOOL,
    targetId: input.target.id,
    subjectSha256: input.subject.sha256,
    evidenceRefs: [ref],
    required: input.required ?? false,
    trusted: input.trusted ?? true,
    summary: input.summary,
    ...(input.details ? { details: input.details } : {}),
  };
}

export function localEvent(check: Check, jobNonce: string, observedAt: string, sequence: number): EvidenceEvent {
  return {
    id: `local:${check.id}:${check.subjectSha256.slice(0, 16)}`,
    sequence,
    source: 'local_inspection',
    checkId: check.id,
    stage: check.stage,
    targetId: check.targetId,
    subjectSha256: check.subjectSha256,
    jobNonce,
    tool: check.tool,
    status: check.status,
    reasonCode: check.reasonCode,
    observedAt,
    summary: check.summary,
    fake: false,
  };
}

export function reportId(subject: Subject, target: Target, type: string): string {
  return `${type}-${shortId(`${subject.sha256}:${target.id}:${type}`)}`;
}

export function defaultTarget(): Target {
  return { id: 'generic', platform: 'unknown', architecture: 'unknown', description: 'No target supplied' };
}

export function finalizeReport<T extends ArtifactReport>(report: T, summaryBytes = 2048): T {
  if (!Number.isSafeInteger(summaryBytes) || summaryBytes < 2) {
    fail('bad_input', 'Agent summary byte budget must be at least 2');
  }
  report.agentSummary = JSON.parse(serializeAgentSummary(report, summaryBytes)) as Record<string, unknown>;
  return report;
}

export function remediationFor(checks: Check[]): string[] {
  const remediation = new Set<string>();
  for (const check of checks) {
    if (check.status === 'failed') {
      remediation.add(`Resolve ${check.id} (${check.reasonCode}) before requesting acceptance.`);
    } else if (check.status === 'blocked' || check.status === 'unknown' || check.status === 'stale') {
      remediation.add(`Obtain trusted evidence for ${check.id} (${check.reasonCode}).`);
    }
  }
  return [...remediation].sort();
}
