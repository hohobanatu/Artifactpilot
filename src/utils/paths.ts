import path from 'node:path';
import { fail } from '../errors.js';

export function normalizeRelativePath(value: string): string {
  if (value.length === 0 || value.includes('\0')) {
    fail('bad_input', 'Subject path is empty or contains a null byte');
  }
  const replaced = value.replaceAll('\\', '/');
  if (path.posix.isAbsolute(replaced) || /^[A-Za-z]:\//.test(replaced)) {
    return path.posix.basename(replaced);
  }
  const parts = replaced.split('/').filter((part) => part.length > 0 && part !== '.');
  if (parts.includes('..')) {
    fail('unsafe_path', 'Subject path must not contain parent traversal');
  }
  const normalized = parts.join('/');
  return normalized.length > 0 ? normalized : path.posix.basename(replaced);
}

export function safeArchivePath(value: string): { normalized: string; traversal: boolean; absolute: boolean } {
  const replaced = value.replaceAll('\\', '/');
  const absolute = path.posix.isAbsolute(replaced) || /^[A-Za-z]:\//.test(replaced) || replaced.startsWith('/');
  const parts = replaced.split('/');
  const traversal = parts.includes('..');
  const normalized = path.posix.normalize(replaced).replace(/^\.\//, '').replace(/^\/+/, '');
  return { normalized, traversal, absolute };
}

export function collisionKey(value: string): string {
  return value.normalize('NFKC').toLowerCase();
}

export function isRemoteReference(value: string): boolean {
  return /^(?:[A-Za-z][A-Za-z0-9+.-]*:|\/\/|#)/.test(value);
}
