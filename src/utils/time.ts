import { fail } from '../errors.js';

export function sourceDateEpochTime(value: string | number | undefined): string | undefined {
  if (value === undefined) return undefined;
  const seconds = typeof value === 'number' ? value : Number(value);
  if (!Number.isSafeInteger(seconds) || seconds < 0) fail('bad_input', 'SOURCE_DATE_EPOCH must be a non-negative integer');
  const date = new Date(seconds * 1000);
  if (!Number.isFinite(date.getTime())) fail('bad_input', 'SOURCE_DATE_EPOCH is outside the supported date range');
  return date.toISOString();
}

export function observationTime(now?: string, sourceDateEpoch?: string | number): string {
  return sourceDateEpochTime(sourceDateEpoch) ?? now ?? new Date().toISOString();
}

export function generatedTime(): string {
  return sourceDateEpochTime(process.env.SOURCE_DATE_EPOCH) ?? new Date().toISOString();
}
