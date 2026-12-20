import { shortId } from './utils/crypto.js';
import { redactValue } from './utils/redact.js';
import { normalizeRelativePath } from './utils/paths.js';
import type { ArtifactReport, Check, DiffReport, EvaluationReport } from './types.js';

type ComparableReport = ArtifactReport | EvaluationReport;

function comparable(check: Check): string {
  return JSON.stringify({ stage: check.stage, status: check.status, reasonCode: check.reasonCode, scope: check.scope, targetId: check.targetId, subjectSha256: check.subjectSha256, trusted: check.trusted, required: check.required, details: check.details ?? null });
}

export function diffReports(before: ComparableReport, after: ComparableReport): DiffReport {
  if (before.schemaVersion !== 1 || after.schemaVersion !== 1) throw new Error('Only schemaVersion 1 reports can be diffed');
  const beforeChecks = new Map(before.checks.map((check) => [check.id, check]));
  const afterChecks = new Map(after.checks.map((check) => [check.id, check]));
  const addedChecks = [...afterChecks.values()].filter((check) => !beforeChecks.has(check.id));
  const removedChecks = [...beforeChecks.values()].filter((check) => !afterChecks.has(check.id));
  const changedChecks: DiffReport['changedChecks'] = [];
  const unchangedChecks: Check[] = [];
  for (const [id, afterCheck] of afterChecks) {
    const beforeCheck = beforeChecks.get(id);
    if (!beforeCheck) continue;
    if (comparable(beforeCheck) === comparable(afterCheck)) unchangedChecks.push(afterCheck);
    else changedChecks.push({ id, before: beforeCheck, after: afterCheck });
  }
  const warnings: string[] = [];
  if (before.subject.sha256 !== after.subject.sha256) warnings.push('Subject hash changed between reports.');
  if (before.target.id !== after.target.id) warnings.push('Target changed between reports.');
  const result: DiffReport = {
    schemaVersion: 1,
    type: 'diff',
    id: `diff-${shortId(`${before.id}:${after.id}`)}`,
    beforeReportId: before.id,
    afterReportId: after.id,
    subject: { ...after.subject, path: normalizeRelativePath(after.subject.path) },
    target: after.target,
    addedChecks,
    removedChecks,
    changedChecks,
    unchangedChecks,
    warnings,
  };
  return redactValue(result) as DiffReport;
}
