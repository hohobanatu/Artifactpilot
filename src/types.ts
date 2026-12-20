export const SCHEMA_VERSION = 1 as const;

export type ArtifactKind = 'deb' | 'apk' | 'exe' | 'appimage' | 'zip' | 'web' | 'unknown';
export type CheckStage = 'identity' | 'structure' | 'dependencies' | 'install' | 'launch' | 'smoke' | 'uninstall';
export type CheckStatus = 'passed' | 'failed' | 'blocked' | 'unknown' | 'stale' | 'not_applicable';
export type EvidenceSource = 'local_inspection' | 'trusted_host_observation' | 'imported_claim';
export type ReportType = 'inspection' | 'plan' | 'evaluation' | 'diff' | 'error';

export interface Tool {
  name: string;
  version: string;
}

export interface Subject {
  path: string;
  kind: ArtifactKind;
  bytes: number;
  sha256: string;
  treeSha256?: string;
  fileCount?: number;
}

export interface Target {
  id: string;
  platform: string;
  architecture: string;
  description?: string;
}

export interface EvidenceRef {
  id: string;
  source: EvidenceSource;
  sha256?: string;
  note?: string;
}

export interface Check {
  id: string;
  stage: CheckStage;
  status: CheckStatus;
  reasonCode: string;
  scope: string;
  tool: Tool;
  targetId: string;
  subjectSha256: string;
  evidenceRefs: EvidenceRef[];
  required: boolean;
  trusted: boolean;
  summary: string;
  details?: Record<string, unknown>;
}

export interface EvidenceEvent {
  id: string;
  sequence: number;
  source: EvidenceSource;
  checkId: string;
  stage: CheckStage;
  targetId: string;
  subjectSha256: string;
  jobNonce: string;
  tool: Tool;
  status: CheckStatus;
  reasonCode: string;
  observedAt: string;
  summary: string;
  fake: boolean;
}

export interface PlanStep {
  id: string;
  checkId: string;
  stage: CheckStage;
  action: 'inspect' | 'simulate_dependencies' | 'install' | 'launch' | 'health' | 'smoke' | 'uninstall' | 'verify_signature' | 'browser_smoke';
  targetId: string;
  subjectSha256: string;
  requires: string[];
  sandbox: boolean;
  timeoutMs: number;
}

export interface ArtifactReport {
  schemaVersion: typeof SCHEMA_VERSION;
  type: 'inspection' | 'plan';
  id: string;
  subject: Subject;
  target: Target;
  jobNonce: string;
  checks: Check[];
  requiredStages: CheckStage[];
  warnings: string[];
  remediation: string[];
  capabilitiesNeeded: string[];
  limitations: string[];
  evidence: EvidenceEvent[];
  steps?: PlanStep[];
  agentSummary?: Record<string, unknown>;
}

export interface AcceptancePolicy {
  schemaVersion: typeof SCHEMA_VERSION;
  id: string;
  requiredStages: CheckStage[];
  allowNotApplicable: boolean;
  requireTrustedRuntime: true;
}

export interface EvaluationReport {
  schemaVersion: typeof SCHEMA_VERSION;
  type: 'evaluation';
  id: string;
  sourceReportId: string;
  subject: Subject;
  target: Target;
  jobNonce: string;
  policy: AcceptancePolicy;
  status: 'passed' | 'failed' | 'incomplete';
  exitCode: 0 | 1 | 2;
  checks: Check[];
  requiredStages: CheckStage[];
  missingEvidence: string[];
  rejectedEvidence: string[];
  warnings: string[];
  remediation: string[];
  capabilitiesNeeded: string[];
  limitations: string[];
  evidence: EvidenceEvent[];
  events: EvidenceEvent[];
  agentSummary?: Record<string, unknown>;
}

export interface DiffReport {
  schemaVersion: typeof SCHEMA_VERSION;
  type: 'diff';
  id: string;
  beforeReportId: string;
  afterReportId: string;
  subject: Subject;
  target: Target;
  addedChecks: Check[];
  removedChecks: Check[];
  changedChecks: Array<{ id: string; before: Check; after: Check }>;
  unchangedChecks: Check[];
  warnings: string[];
}

export interface ErrorReport {
  schemaVersion: typeof SCHEMA_VERSION;
  type: 'error';
  error: {
    code: string;
    message: string;
  };
}

export interface InspectOptions {
  path: string;
  target?: Target;
  jobNonce?: string;
  maxBytes?: number;
  summaryBytes?: number;
  now?: string;
  sourceDateEpoch?: string | number;
  timeoutMs?: number;
}

export interface EvaluateRequest {
  report: ArtifactReport;
  policy: AcceptancePolicy;
  jobNonce: string;
  importedEvidence?: EvidenceEvent[];
  now?: string;
  summaryBytes?: number;
}

export interface EvidenceBinding {
  jobNonce: string;
  targetId: string;
  tool: Tool;
  checkId: string;
  subjectSha256: string;
  stage: CheckStage;
}

export interface HostObservation {
  id: string;
  sequence: number;
  checkId: string;
  stage: CheckStage;
  targetId: string;
  subjectSha256: string;
  jobNonce: string;
  tool: Tool;
  status: CheckStatus;
  reasonCode: string;
  observedAt: string;
  summary: string;
}

export interface HostEvidenceHost {
  trusted: boolean;
  mode?: 'real' | 'fake';
  observe?: (binding: EvidenceBinding) => Promise<HostObservation> | HostObservation;
  priorEvents?: EvidenceEvent[];
}

export interface ExecutionPolicy {
  maxBytes?: number;
  maxEntries?: number;
  maxSteps?: number;
  maxCpuMs?: number;
  maxMemoryBytes?: number;
  timeoutMs?: number;
  allowedActions?: PlanStep['action'][];
  network?: 'none';
}

export interface ExecutionGrant {
  jobNonce: string;
  targetId: string;
  subjectSha256: string;
  approvalId: string;
  sandboxId: string;
  stages: CheckStage[];
  verifySubject?: (expected: { targetId: string; sha256: string }) => Promise<boolean> | boolean;
  policy?: ExecutionPolicy;
}

export interface ExecutionContext {
  grant: ExecutionGrant;
  binding: EvidenceBinding;
  signal: AbortSignal;
}

export interface PlanExecutor {
  execute(step: PlanStep, context: ExecutionContext): Promise<HostObservation>;
  cleanup?(context: ExecutionContext): Promise<void>;
}

export interface AgentSummaryInput {
  status: string;
  blockers: Array<{ id: string; stage: CheckStage; reasonCode: string }>;
  incomplete: Array<{ id: string; stage: CheckStage; reasonCode: string }>;
  warnings: string[];
  remediation: string[];
}
