import { ARTIFACTPILOT_TOOL } from './report.js';
import { shortId } from './utils/crypto.js';
import type { ArtifactReport } from './types.js';

export interface SbomComponent {
  'bom-ref': string;
  type: 'application' | 'library' | 'file';
  name: string;
  version?: string;
  hashes?: { 'SHA-256': string };
  properties?: Array<{ name: string; value: string }>;
}

export interface SbomReport {
  bomFormat: 'CycloneDX';
  specVersion: '1.6';
  version: 1;
  metadata: {
    timestamp?: string;
    tools: Array<{ name: string; version: string }>;
  };
  components: SbomComponent[];
  dependencies: Array<{ ref: string; dependsOn: string[] }>;
}

function details(report: ArtifactReport): Record<string, unknown> {
  return report.checks.find((check) => check.stage === 'identity')?.details ?? {};
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
}

function componentRef(prefix: string, value: string): string {
  return `${prefix}:${shortId(value)}`;
}

export function createSbom(report: ArtifactReport, options: { timestamp?: string } = {}): SbomReport {
  if (report.schemaVersion !== 1) throw new Error('Only schemaVersion 1 reports can produce an SBOM');
  const metadata = details(report);
  const rootRef = report.subject.sha256;
  const components: SbomComponent[] = [{
    'bom-ref': rootRef,
    type: 'application',
    name: report.subject.path,
    hashes: { 'SHA-256': report.subject.sha256 },
    properties: [{ name: 'artifactpilot:kind', value: report.subject.kind }],
  }];
  const version = typeof metadata.version === 'string' && metadata.version ? metadata.version : undefined;
  if (version) components[0].version = version;
  const dependencies: SbomComponent[] = [];
  const dependsOn: string[] = [];
  const addDependency = (name: string, kind: string): void => {
    const ref = componentRef(kind, name);
    if (dependsOn.includes(ref)) return;
    dependsOn.push(ref);
    dependencies.push({
      'bom-ref': ref,
      type: 'library',
      name,
      properties: [{ name: 'artifactpilot:evidence', value: 'metadata_only_unresolved' }],
    });
  };
  if (report.subject.kind === 'deb') for (const name of strings(metadata.dependencies)) addDependency(name, 'deb');
  if (report.subject.kind === 'exe') {
    const structure = report.checks.find((check) => check.stage === 'structure');
    for (const name of strings(structure?.details?.imports)) addDependency(name, 'pe-import');
  }
  if (report.subject.kind === 'apk') {
    const sdk = report.checks.find((check) => check.id.endsWith(':sdk_abi'));
    for (const abi of strings(sdk?.details?.abis)) addDependency(`lib/${abi}`, 'apk-abi');
  }
  const files = Array.isArray(metadata.files) ? metadata.files as Array<Record<string, unknown>> : [];
  for (const file of files) {
    const fileName = typeof file.path === 'string' ? file.path : typeof file.name === 'string' ? file.name : undefined;
    if (!fileName) continue;
    const ref = componentRef('file', fileName);
    const component: SbomComponent = { 'bom-ref': ref, type: 'file', name: fileName };
    if (typeof file.sha256 === 'string' && /^[0-9a-f]{64}$/.test(file.sha256)) component.hashes = { 'SHA-256': file.sha256 };
    components.push(component);
  }
  if (report.subject.kind === 'zip' && files.length === 0) {
    const identity = report.checks.find((check) => check.stage === 'identity');
    const entries = Array.isArray(identity?.details?.entries) ? identity.details.entries as Array<Record<string, unknown>> : [];
    for (const entry of entries) {
      if (typeof entry.name !== 'string') continue;
      components.push({ 'bom-ref': componentRef('zip-entry', entry.name), type: 'file', name: entry.name });
    }
  }
  const timestamp = options.timestamp ?? report.evidence[0]?.observedAt;
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      ...(timestamp ? { timestamp } : {}),
      tools: [{ ...ARTIFACTPILOT_TOOL }],
    },
    components: [...components, ...dependencies],
    dependencies: [{ ref: rootRef, dependsOn }],
  };
}
