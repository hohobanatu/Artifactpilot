import { fail } from './errors.js';
import type { Target } from './types.js';

const presets: Record<string, Target> = {
  'ubuntu-22.04-x64': { id: 'ubuntu-22.04-x64', platform: 'ubuntu-22.04', architecture: 'x64', description: 'Ubuntu 22.04 LTS x86-64' },
  'ubuntu-22.04-arm64': { id: 'ubuntu-22.04-arm64', platform: 'ubuntu-22.04', architecture: 'arm64', description: 'Ubuntu 22.04 LTS ARM64' },
  'ubuntu-24.04-x64': { id: 'ubuntu-24.04-x64', platform: 'ubuntu-24.04', architecture: 'x64', description: 'Ubuntu 24.04 LTS x86-64' },
  'ubuntu-24.04-arm64': { id: 'ubuntu-24.04-arm64', platform: 'ubuntu-24.04', architecture: 'arm64', description: 'Ubuntu 24.04 LTS ARM64' },
  'ubuntu-26.04-x64': { id: 'ubuntu-26.04-x64', platform: 'ubuntu-26.04', architecture: 'x64', description: 'Ubuntu 26.04 LTS x86-64' },
  'ubuntu-26.04-arm64': { id: 'ubuntu-26.04-arm64', platform: 'ubuntu-26.04', architecture: 'arm64', description: 'Ubuntu 26.04 LTS ARM64' },
  'android-generic': { id: 'android-generic', platform: 'android', architecture: 'generic', description: 'Disposable Android emulator target' },
  'windows-generic': { id: 'windows-generic', platform: 'windows', architecture: 'generic', description: 'Native Windows target' },
  'linux-generic': { id: 'linux-generic', platform: 'linux', architecture: 'generic', description: 'Generic Linux target' },
  'web-offline': { id: 'web-offline', platform: 'offline-browser', architecture: 'generic', description: 'Private offline loopback browser target' },
};

export function resolveTarget(value?: string | Target): Target {
  if (!value) {
    return { id: 'generic', platform: 'unknown', architecture: 'unknown', description: 'No target supplied' };
  }
  if (typeof value !== 'string') {
    if (!value.id || !value.platform || !value.architecture) {
      fail('bad_input', 'Target id, platform and architecture are required');
    }
    return { ...value };
  }
  if (value.trim().startsWith('{')) {
    try {
      return resolveTarget(JSON.parse(value) as Target);
    } catch {
      fail('bad_input', 'Target JSON is invalid');
    }
  }
  const target = presets[value];
  if (!target) {
    fail('unknown_target', `Unknown target preset: ${value}`);
  }
  return { ...target };
}

export function targetPresets(): Target[] {
  return Object.values(presets).map((target) => ({ ...target }));
}
