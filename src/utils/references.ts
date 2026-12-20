import path from 'node:path';
import { isRemoteReference } from './paths.js';

export interface ReferenceResult {
  local: string[];
  remote: string[];
  invalid: string[];
}

export function extractReferences(data: Uint8Array): ReferenceResult {
  const text = new TextDecoder('utf-8', { fatal: false }).decode(data);
  const result: ReferenceResult = { local: [], remote: [], invalid: [] };
  const patterns = [/\b(?:src|href)\s*=\s*["']([^"']+)["']/gi, /\burl\(\s*["']?([^\)"']+)["']?\s*\)/gi];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      const reference = match[1]?.trim() ?? '';
      if (!reference) continue;
      if (isRemoteReference(reference)) {
        result.remote.push(reference);
      } else {
        result.local.push(reference);
      }
    }
  }
  return result;
}

export function resolveReference(baseFile: string, reference: string): string | undefined {
  const clean = reference.split('#')[0]?.split('?')[0] ?? '';
  if (!clean) return undefined;
  if (clean.startsWith('/')) return undefined;
  const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(baseFile), clean));
  if (resolved === '..' || resolved.startsWith('../') || path.posix.isAbsolute(resolved)) return undefined;
  return resolved.replace(/^\.\//, '');
}
