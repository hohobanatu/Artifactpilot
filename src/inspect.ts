import fs from 'node:fs/promises';
import path from 'node:path';
import { loadFile } from './subject.js';
import { resolveTarget } from './targets.js';
import { observationTime } from './utils/time.js';
import { ensureDeadline } from './utils/deadline.js';
import { finalizeReport, localEvent, remediationFor, reportId } from './report.js';
import { inspectDeb } from './adapters/deb.js';
import { inspectApk } from './adapters/apk.js';
import { inspectExe } from './adapters/exe.js';
import { inspectAppImage } from './adapters/appimage.js';
import { inspectZip } from './adapters/zip.js';
import { inspectWeb, loadWebDirectory } from './adapters/web.js';
import { inspectUnknown } from './adapters/unknown.js';
import type { AdapterInput } from './adapters/types.js';
import type { ArtifactReport, InspectOptions } from './types.js';

export async function inspectArtifact(input: InspectOptions | string): Promise<ArtifactReport> {
  const options = typeof input === 'string' ? { path: input } : input;
  const maxBytes = options.maxBytes ?? 256 * 1024 * 1024;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) throw new Error('Invalid byte limit');
  const timeoutMs = options.timeoutMs ?? 30000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) throw new Error('Invalid inspection timeout');
  const deadline = Date.now() + timeoutMs;
  const target = resolveTarget(options.target);
  const absolutePath = path.resolve(options.path);
  const stat = await fs.lstat(absolutePath);
  let adapterInput: AdapterInput;
  if (stat.isDirectory()) {
    const tree = await loadWebDirectory(options.path, maxBytes, deadline);
    adapterInput = {
      subject: tree.subject,
      data: new Uint8Array(),
      target,
      jobNonce: options.jobNonce ?? `local:${tree.subject.sha256}`,
      now: observationTime(options.now, options.sourceDateEpoch),
      maxBytes,
      deadline,
      webFiles: tree.files,
      webUnsafe: tree.unsafe,
    };
  } else {
    const loaded = await loadFile(options.path, maxBytes);
    adapterInput = {
      subject: loaded.subject,
      data: loaded.data,
      target,
      jobNonce: options.jobNonce ?? `local:${loaded.subject.sha256}`,
      now: observationTime(options.now, options.sourceDateEpoch),
      maxBytes,
      deadline,
    };
  }
  ensureDeadline(deadline);
  let result;
  switch (adapterInput.subject.kind) {
    case 'deb': result = await inspectDeb(adapterInput); break;
    case 'apk': result = await inspectApk(adapterInput); break;
    case 'exe': result = await inspectExe(adapterInput); break;
    case 'appimage': result = await inspectAppImage(adapterInput); break;
    case 'zip': result = await inspectZip(adapterInput); break;
    case 'web': result = await inspectWeb(adapterInput); break;
    default: result = await inspectUnknown(adapterInput);
  }
  ensureDeadline(deadline);
  for (const check of result.checks) {
    if (result.requiredStages.includes(check.stage) && check.id.split(':').length === 2) check.required = true;
  }
  const evidence = result.checks.map((check, index) => localEvent(check, adapterInput.jobNonce, adapterInput.now, index + 1));
  const warnings = [...result.warnings];
  if (target.id === 'generic') warnings.push('No explicit target was supplied; runtime acceptance requires a target and acceptance policy.');
  const report: ArtifactReport = {
    schemaVersion: 1,
    type: 'inspection',
    id: reportId(adapterInput.subject, target, 'inspection'),
    subject: adapterInput.subject,
    target,
    jobNonce: adapterInput.jobNonce,
    checks: result.checks,
    requiredStages: [...new Set(result.requiredStages)],
    warnings,
    remediation: remediationFor(result.checks),
    capabilitiesNeeded: [...new Set(result.capabilitiesNeeded)].sort(),
    limitations: [...new Set(result.limitations)],
    evidence,
  };
  return finalizeReport(report, options.summaryBytes ?? 2048);
}
