import { fail } from '../errors.js';

export function ensureDeadline(deadline?: number): void {
  if (deadline !== undefined && Date.now() > deadline) fail('timeout', 'Inspection deadline exceeded');
}
