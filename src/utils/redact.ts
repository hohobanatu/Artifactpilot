export function redactText(value: unknown, maxBytes = 512): string {
  let text = String(value ?? '');
  const absolutePath = new RegExp(String.raw`(^|[\s=\"'>(])(?:[A-Za-z]:[\\\x2f]|\x2f)[^\s\"'<>]*`, 'g');
  text = text.replace(absolutePath, (match, prefix: string) => `${prefix}<path>`);
  text = text.replace(/(https?:\/\/)[^\s/@]+:[^\s/@]+@/gi, '$1<redacted>@');
  text = text.replace(/((?:token|secret|password|api[_-]?key)\s*[:=]\s*)[^\s&;]+/gi, '$1<redacted>');
  const encoder = new TextEncoder();
  let used = 0;
  let result = '';
  for (const character of text) {
    const size = encoder.encode(character).byteLength;
    if (used + size > maxBytes) break;
    result += character;
    used += size;
  }
  return result;
}

export function redactReasonCode(value: unknown): string {
  return redactText(value, 128).replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 128);
}

export function redactValue(value: unknown, depth = 0): unknown {
  if (typeof value === 'string') return redactText(value);
  if (value === null || typeof value !== 'object') return value;
  if (depth > 4) return '<redacted>';
  if (Array.isArray(value)) return value.map((item) => redactValue(item, depth + 1));
  const result: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) result[redactText(key, 128)] = redactValue(item, depth + 1);
  return result;
}
