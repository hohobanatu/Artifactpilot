import { fail } from './errors.js';
import { ARTIFACTPILOT_TOOL, remediationFor } from './report.js';
import { serializeAgentSummary } from './summary.js';
import { shortId } from './utils/crypto.js';
import { redactReasonCode, redactText, redactValue } from './utils/redact.js';
import { normalizeRelativePath } from './utils/paths.js';
import type { AcceptancePolicy, ArtifactReport, Check, CheckStage, EvaluationReport, EvidenceBinding, EvidenceEvent, EvidenceSource, EvaluateRequest, HostEvidenceHost, HostObservation } from './types.js';

const runtimeStages = new Set<CheckStage>(['dependencies', 'install', 'launch', 'smoke', 'uninstall']);
const stages: CheckStage[] = ['identity', 'structure', 'dependencies', 'install', 'launch', 'smoke', 'uninstall'];

function cloneCheck(check: Check): Check {
  return {
    ...check,
    summary: redactText(check.summary),
    reasonCode: redactReasonCode(check.reasonCode),
    scope: redactText(check.scope),
    evidenceRefs: check.evidenceRefs.map((ref) => ({ ...ref, id: redactText(ref.id, 256), note: ref.note ? redactText(ref.note) : undefined })),
    details: check.details ? redactValue(check.details) as Record<string, unknown> : undefined,
  };
}

function validPolicy(policy: AcceptancePolicy): void {
  if (policy.schemaVersion !== 1 || !/^[A-Za-z0-9._-]+$/.test(policy.id ?? '') || !Array.isArray(policy.requiredStages) || policy.requiredStages.length === 0 || policy.requireTrustedRuntime !== true || typeof policy.allowNotApplicable !== 'boolean') {
    fail('bad_policy', 'An explicit schemaVersion 1 acceptance policy is required');
  }
  if (policy.requiredStages.some((stage) => !stages.includes(stage))) fail('bad_policy', 'Acceptance policy contains an unknown stage');
}

function sameTool(left: { name: string; version: string }, right: { name: string; version: string }): boolean {
  return left.name === right.name && left.version === right.version;
}

function bindingFor(check: Check, jobNonce: string): EvidenceBinding {
  return { jobNonce, targetId: check.targetId, tool: check.tool, checkId: check.id, subjectSha256: check.subjectSha256, stage: check.stage };
}

function observationMatches(observation: HostObservation, binding: EvidenceBinding): boolean {
  return observation.checkId === binding.checkId && observation.stage === binding.stage && observation.targetId === binding.targetId && observation.subjectSha256 === binding.subjectSha256 && observation.jobNonce === binding.jobNonce && sameTool(observation.tool, binding.tool);
}

function eventKey(event: EvidenceEvent): string {
  return [event.checkId, event.stage, event.targetId, event.subjectSha256, event.tool.name, event.tool.version].join('|');
}

function sameEvent(left: EvidenceEvent, right: EvidenceEvent): boolean {
  return left.id === right.id && left.sequence === right.sequence && left.checkId === right.checkId && left.stage === right.stage && left.targetId === right.targetId && left.subjectSha256 === right.subjectSha256 && left.jobNonce === right.jobNonce && sameTool(left.tool, right.tool) && left.status === right.status && left.reasonCode === right.reasonCode && left.observedAt === right.observedAt;
}

function sanitizeEvent(event: EvidenceEvent, preserveBinding = false): EvidenceEvent {
  const sanitized: EvidenceEvent = {
    ...event,
    id: redactText(event.id, 256),
    summary: redactText(event.summary),
    reasonCode: redactReasonCode(event.reasonCode),
    tool: { name: redactText(event.tool.name, 128), version: redactText(event.tool.version, 128) },
  };
  if (!preserveBinding) {
    sanitized.checkId = redactText(event.checkId, 256);
    sanitized.targetId = redactText(event.targetId, 256);
    sanitized.jobNonce = redactText(event.jobNonce, 256);
    sanitized.subjectSha256 = redactText(event.subjectSha256, 128);
  }
  return sanitized;
}

function sourceForHost(host: HostEvidenceHost): { source: EvidenceSource; fake: boolean; trusted: boolean } {
  const trusted = host.trusted === true && host.mode !== 'fake';
  return { source: trusted ? 'trusted_host_observation' : 'imported_claim', fake: !trusted, trusted };
}

function needsHost(check: Check): boolean {
  if (check.id.endsWith(':signature') && check.reasonCode === 'no_signature_present') return false;
  return runtimeStages.has(check.stage) || check.id.endsWith(':signature') || check.reasonCode.includes('trusted_');
}

function canPass(check: Check, events: EvidenceEvent[], report: ArtifactReport, jobNonce: string): boolean {
  if (!check.trusted || check.status !== 'passed') return false;
  if ((!runtimeStages.has(check.stage) && !check.id.endsWith(':signature')) || (check.id.endsWith(':signature') && check.reasonCode === 'no_signature_present')) {
    return check.evidenceRefs.some((ref) => ref.source === 'local_inspection') && events.some((event) => event.checkId === check.id && event.source === 'local_inspection' && event.subjectSha256 === report.subject.sha256);
  }
  return events.some((event) => event.checkId === check.id && event.stage === check.stage && event.source === 'trusted_host_observation' && !event.fake && event.status === 'passed' && event.targetId === report.target.id && event.subjectSha256 === report.subject.sha256 && event.jobNonce === jobNonce && sameTool(event.tool, check.tool));
}

function canFail(check: Check, events: EvidenceEvent[], report: ArtifactReport, jobNonce: string): boolean {
  if ((!runtimeStages.has(check.stage) && !check.id.endsWith(':signature')) || (check.id.endsWith(':signature') && check.reasonCode === 'no_signature_present')) {
    return check.evidenceRefs.some((ref) => ref.source === 'local_inspection') && events.some((event) => event.checkId === check.id && event.source === 'local_inspection' && event.status === 'failed' && event.subjectSha256 === report.subject.sha256);
  }
  return events.some((event) => event.checkId === check.id && event.stage === check.stage && event.source === 'trusted_host_observation' && !event.fake && event.status === 'failed' && event.targetId === report.target.id && event.subjectSha256 === report.subject.sha256 && event.jobNonce === jobNonce && sameTool(event.tool, check.tool));
}

function applyTrustedEvent(check: Check, event: EvidenceEvent): void {
  check.status = event.status;
  check.reasonCode = event.reasonCode;
  check.summary = event.summary;
  check.trusted = event.source === 'trusted_host_observation' && !event.fake;
  if (!check.evidenceRefs.some((ref) => ref.id === event.id)) check.evidenceRefs.push({ id: event.id, source: event.source });
}

export async function evaluateEvidence(request: EvaluateRequest, host: HostEvidenceHost = { trusted: false }): Promise<EvaluationReport> {
  const report = request.report;
  if (!report || report.schemaVersion !== 1 || (report.type !== 'inspection' && report.type !== 'plan')) fail('bad_input', 'A schemaVersion 1 inspection or plan is required');
  validPolicy(request.policy);
  if (!request.jobNonce || request.jobNonce !== report.jobNonce) fail('job_nonce_mismatch', 'Evaluation job nonce must match the report job nonce');
  if (!/^[0-9a-f]{64}$/.test(report.subject.sha256) || !/^[A-Za-z0-9:._-]+$/.test(report.jobNonce) || !/^[A-Za-z0-9._-]+$/.test(report.target.id)) fail('bad_input', 'Report subject, target or job nonce contains an invalid binding value');
  const safeSubject = { ...report.subject, path: normalizeRelativePath(report.subject.path) };
  const safeTarget = { ...report.target, ...(report.target.description ? { description: redactText(report.target.description) } : {}) };
  if (report.checks.some((check) => !/^[A-Za-z0-9_.:-]+$/.test(check.id))) fail('bad_input', 'Report contains an invalid check id');
  const checks = report.checks.map(cloneCheck);
  const warnings = report.warnings.map((warning) => redactText(warning));
  const events: EvidenceEvent[] = report.evidence.map((event) => sanitizeEvent({
    ...event,
    source: event.source === 'local_inspection' ? 'local_inspection' : 'imported_claim',
    fake: event.source === 'local_inspection' ? event.fake : true,
    tool: { ...event.tool },
  }));
  if (report.evidence.some((event) => event.source !== 'local_inspection')) warnings.push('Non-local evidence embedded in a report is untrusted and cannot bless acceptance.');
  const rejected: string[] = [];
  const hostEvents: EvidenceEvent[] = (host.priorEvents ?? []).map((event) => sanitizeEvent({ ...event, tool: { ...event.tool } }, true));
  const hostSource = sourceForHost(host);
  if (!hostSource.trusted && (host.observe || hostEvents.length > 0)) warnings.push('Fake or untrusted host evidence cannot bless acceptance.');
  for (const event of hostEvents) {
    event.source = hostSource.source;
    event.fake = hostSource.fake;
  }
  const imported = (request.importedEvidence ?? []).map((event) => sanitizeEvent({ ...event, source: 'imported_claim' as const, fake: event.fake === true, tool: { ...event.tool } }));
  for (const check of checks) {
    if (check.status === 'passed' && check.trusted === false) {
      check.status = 'unknown';
      check.reasonCode = 'untrusted_claim_cannot_bless_check';
      check.evidenceRefs = [];
      warnings.push(`Untrusted claim ignored for ${check.id}.`);
    }
    if (runtimeStages.has(check.stage) && check.status === 'passed') {
      check.status = 'unknown';
      check.reasonCode = 'runtime_requires_trusted_host_observation';
      check.trusted = false;
      check.evidenceRefs = [];
      warnings.push(`Local or imported runtime PASS ignored for ${check.id}.`);
    }
  }
  const prior = [...hostEvents].sort((left, right) => left.sequence - right.sequence || left.id.localeCompare(right.id));
  const acceptedPrior: EvidenceEvent[] = [];
  for (const event of prior) {
    const check = checks.find((candidate) => candidate.id === event.checkId);
    if (!check || event.jobNonce !== request.jobNonce || event.targetId !== report.target.id || event.subjectSha256 !== report.subject.sha256 || !sameTool(event.tool, check.tool)) {
      rejected.push(`${event.id}:binding_mismatch`);
      continue;
    }
    const duplicate = acceptedPrior.find((candidate) => candidate.checkId === event.checkId && candidate.sequence === event.sequence);
    if (duplicate) {
      rejected.push(`${event.id}:${sameEvent(duplicate, event) ? 'replay' : 'conflict'}`);
      continue;
    }
    const latest = acceptedPrior.filter((candidate) => eventKey(candidate) === eventKey(event)).sort((left, right) => right.sequence - left.sequence)[0];
    if (latest && (event.sequence < latest.sequence || Date.parse(event.observedAt) < Date.parse(latest.observedAt))) {
      rejected.push(`${event.id}:stale`);
      continue;
    }
    acceptedPrior.push(event);
    events.push(event);
    if (hostSource.trusted) applyTrustedEvent(check, event);
    else warnings.push(`Fake or untrusted prior evidence ignored for ${check.id}.`);
  }
  const observed: EvidenceEvent[] = [];
  if (host.observe) {
    for (const check of checks) {
      if (!check.required || !needsHost(check)) continue;
      const binding = bindingFor(check, request.jobNonce);
      let observation: HostObservation;
      try {
        observation = await host.observe(binding);
      } catch {
        rejected.push(`${check.id}:observer_failed`);
        continue;
      }
      if (!observationMatches(observation, binding) || !Number.isSafeInteger(observation.sequence) || observation.sequence < 1 || !Number.isFinite(Date.parse(observation.observedAt))) {
        rejected.push(`${check.id}:binding_mismatch`);
        continue;
      }
      const event: EvidenceEvent = sanitizeEvent({ ...observation, tool: { ...observation.tool }, source: hostSource.source, fake: hostSource.fake }, true);
      const duplicate = [...prior, ...observed].find((candidate) => candidate.checkId === event.checkId && candidate.sequence === event.sequence);
      if (duplicate) {
        rejected.push(`${event.id}:${sameEvent(duplicate, event) ? 'replay' : 'conflict'}`);
        continue;
      }
      const latest = [...acceptedPrior, ...observed].filter((candidate) => eventKey(candidate) === eventKey(event)).sort((left, right) => right.sequence - left.sequence)[0];
      if (latest && (event.sequence < latest.sequence || Date.parse(event.observedAt) < Date.parse(latest.observedAt))) {
        rejected.push(`${event.id}:stale`);
        continue;
      }
      observed.push(event);
    }
  }
  observed.sort((left, right) => left.sequence - right.sequence || left.id.localeCompare(right.id));
  for (const event of observed) {
    const check = checks.find((candidate) => candidate.id === event.checkId);
    if (!check) continue;
    events.push(event);
    if (!hostSource.trusted) {
      warnings.push(`Fake or untrusted host evidence ignored for ${check.id}.`);
      continue;
    }
    applyTrustedEvent(check, event);
  }
  for (const event of imported) {
    events.push(event);
    warnings.push(`Imported evidence ${event.id} is untrusted and does not change acceptance.`);
  }
  for (const check of checks) {
    if (needsHost(check) && check.required && check.status !== 'passed' && check.status !== 'failed') {
      if (check.reasonCode === 'plan_only' || check.reasonCode === 'evidence_required' || check.reasonCode === 'missing_trusted_evidence') check.reasonCode = 'missing_trusted_evidence';
    }
    if (runtimeStages.has(check.stage) && check.status === 'failed' && !canFail(check, events, report, request.jobNonce)) {
      check.status = 'unknown';
      check.reasonCode = 'untrusted_failure_claim';
      check.trusted = false;
    }
    if (check.status === 'passed' && !canPass(check, events, report, request.jobNonce)) {
      check.status = 'unknown';
      check.reasonCode = 'missing_or_untrusted_evidence';
      check.trusted = false;
    }
  }
  for (const stage of request.policy.requiredStages) {
    if (!checks.some((check) => check.required && check.stage === stage)) {
      const placeholder = cloneCheck({
        id: `${report.subject.kind}:${stage}:missing`, stage, status: 'unknown', reasonCode: 'missing_check', scope: 'acceptance_policy', tool: ARTIFACTPILOT_TOOL,
        targetId: report.target.id, subjectSha256: report.subject.sha256, evidenceRefs: [], required: true, trusted: false,
        summary: `No planned check exists for required stage ${stage}`,
      });
      checks.push(placeholder);
    }
  }
  const requiredChecks = checks.filter((check) => check.required && request.policy.requiredStages.includes(check.stage));
  const failed = requiredChecks.filter((check) => check.status === 'failed' && canFail(check, events, report, request.jobNonce));
  const incomplete = requiredChecks.filter((check) => {
    if (check.status === 'not_applicable') return !request.policy.allowNotApplicable;
    return check.status !== 'passed' || !canPass(check, events, report, request.jobNonce);
  });
  const status = failed.length > 0 ? 'failed' : incomplete.length > 0 ? 'incomplete' : 'passed';
  const exitCode = status === 'failed' ? 1 : status === 'incomplete' ? 2 : 0;
  const missingEvidence = incomplete.map((check) => `${check.id}:${check.reasonCode}`).sort();
  const allEvents = [...events].sort((left, right) => left.sequence - right.sequence || left.id.localeCompare(right.id));
  const evaluation: EvaluationReport = {
    schemaVersion: 1,
    type: 'evaluation',
    id: `evaluation-${shortId(`${report.id}:${request.jobNonce}:${request.policy.id}`)}`,
    sourceReportId: redactText(report.id, 256),
    subject: safeSubject,
    target: safeTarget,
    jobNonce: request.jobNonce,
    policy: request.policy,
    status,
    exitCode,
    checks,
    requiredStages: [...request.policy.requiredStages],
    missingEvidence,
    rejectedEvidence: [...new Set(rejected.map((entry) => redactText(entry, 512)))].sort(),
    warnings: [...new Set(warnings)],
    remediation: remediationFor(requiredChecks),
    capabilitiesNeeded: report.capabilitiesNeeded.map((capability) => redactText(capability)),
    limitations: [...report.limitations.map((limitation) => redactText(limitation)), 'Evaluation does not execute an artifact or grant host permissions.'],
    evidence: allEvents,
    events: allEvents,
  };
  const summaryBytes = request.summaryBytes ?? 2048;
  if (!Number.isSafeInteger(summaryBytes) || summaryBytes < 2) fail('bad_input', 'Agent summary byte budget must be at least 2');
  evaluation.agentSummary = JSON.parse(serializeAgentSummary(evaluation, summaryBytes)) as Record<string, unknown>;
  return evaluation;
}
