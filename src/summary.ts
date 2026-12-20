import type { AgentSummaryInput, Check, CheckStage } from './types.js';

function bytes(value: string): number {
  return new TextEncoder().encode(value).byteLength;
}

function overall(checks: Check[]): string {
  if (checks.some((check) => check.status === 'failed')) return 'failed';
  if (checks.some((check) => ['blocked', 'unknown', 'stale'].includes(check.status))) return 'incomplete';
  return 'passed';
}

function item(check: Check): { id: string; stage: CheckStage; reasonCode: string } {
  return { id: check.id, stage: check.stage, reasonCode: check.reasonCode };
}

export function agentSummaryInput(report: { checks: Check[]; warnings: string[]; remediation: string[] }): AgentSummaryInput {
  return {
    status: overall(report.checks),
    blockers: report.checks.filter((check) => check.status === 'failed').map(item),
    incomplete: report.checks.filter((check) => ['blocked', 'unknown', 'stale'].includes(check.status)).map(item),
    warnings: [...report.warnings],
    remediation: [...report.remediation],
  };
}

export function serializeAgentSummary(report: { checks: Check[]; warnings: string[]; remediation: string[] }, budgetBytes = 2048): string {
  if (!Number.isSafeInteger(budgetBytes) || budgetBytes < 2) {
    throw new Error('Agent summary byte budget must be at least 2');
  }
  const input = agentSummaryInput(report);
  let summary: Record<string, unknown> = {
    status: input.status,
    blockers: input.blockers,
    incomplete: input.incomplete,
    warnings: input.warnings.slice(0, 4),
    remediation: input.remediation.slice(0, 4),
  };
  let serialized = JSON.stringify(summary);
  const array = (key: string): unknown[] | undefined => Array.isArray(summary[key]) ? summary[key] as unknown[] : undefined;
  const reduce = (): boolean => {
    const warnings = array('warnings');
    if (warnings && warnings.length > 0) {
      warnings.pop();
      return true;
    }
    const remediation = array('remediation');
    if (remediation && remediation.length > 0) {
      remediation.pop();
      return true;
    }
    const incomplete = array('incomplete');
    if (incomplete && incomplete.length > 1) {
      incomplete.pop();
      return true;
    }
    const blockers = array('blockers');
    if (blockers && blockers.length > 1) {
      blockers.pop();
      return true;
    }
    if (incomplete && incomplete.length === 1) {
      delete summary.incomplete;
      return true;
    }
    if (warnings) {
      delete summary.warnings;
      return true;
    }
    if (remediation) {
      delete summary.remediation;
      return true;
    }
    if (blockers && blockers.length === 1) {
      delete summary.blockers;
      return true;
    }
    return false;
  };
  while (bytes(serialized) > budgetBytes && reduce()) {
    serialized = JSON.stringify(summary);
  }
  if (bytes(serialized) > budgetBytes) {
    summary = { status: input.status };
    serialized = JSON.stringify(summary);
  }
  if (bytes(serialized) > budgetBytes) {
    return '{}';
  }
  return serialized;
}
