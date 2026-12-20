import type { Check, CheckStage, Subject, Target } from '../types.js';

export interface AdapterInput {
  subject: Subject;
  data: Uint8Array;
  target: Target;
  jobNonce: string;
  now: string;
  maxBytes: number;
  deadline?: number;
  webFiles?: WebFile[];
  webUnsafe?: string[];
}

export interface WebFile {
  path: string;
  data: Uint8Array;
  sha256: string;
}

export interface AdapterResult {
  checks: Check[];
  warnings: string[];
  limitations: string[];
  capabilitiesNeeded: string[];
  requiredStages: CheckStage[];
}

export function adapterResult(checks: Check[], requiredStages: CheckStage[], warnings: string[] = [], limitations: string[] = [], capabilitiesNeeded: string[] = []): AdapterResult {
  return { checks, requiredStages, warnings, limitations, capabilitiesNeeded };
}
