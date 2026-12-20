import { makeCheck } from '../report.js';
import type { AdapterInput, AdapterResult } from './types.js';
import { adapterResult } from './types.js';

export async function inspectUnknown(input: AdapterInput): Promise<AdapterResult> {
  const { subject, target } = input;
  const identity = makeCheck({
    kind: 'unknown', stage: 'identity', status: 'passed', reasonCode: 'bytes_hashed_format_unknown', scope: 'byte_identity', target, subject,
    summary: 'Artifact bytes were hashed; format is unknown',
    details: { bytes: subject.bytes, sha256: subject.sha256 },
  });
  const structure = makeCheck({
    kind: 'unknown', stage: 'structure', status: 'blocked', reasonCode: 'unsupported_format', scope: 'format_inspection', target, subject,
    summary: 'No safe parser is available for this format',
  });
  return adapterResult([identity, structure], ['identity', 'structure'], ['Unsupported artifact format; runtime verification is not planned.'], ['Unsupported formats are reported explicitly.'], []);
}
