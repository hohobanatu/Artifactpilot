#!/usr/bin/env node
import fs from 'node:fs/promises';
import readline from 'node:readline';
import { inspectArtifact } from './inspect.js';
import { planVerification } from './plan.js';
import { evaluateEvidence } from './evaluate.js';
import { diffReports } from './diff.js';
import { createSbom } from './sbom.js';
import { verifyAttestation, type DsseEnvelope, type TrustAnchor } from './attestation.js';
import { ArtifactPilotError, errorReport } from './errors.js';
import { runJsonl } from './jsonl.js';
import { targetPresets } from './targets.js';
import type { AcceptancePolicy, ArtifactReport, EvaluationReport, EvidenceEvent, InspectOptions, Target } from './types.js';

interface CommandResult {
  result: unknown;
  exitCode: number;
}

function requiredString(value: unknown, name: string): string {
  if (typeof value !== 'string' || value.length === 0) throw new ArtifactPilotError('bad_input', `${name} is required`);
  return value;
}

function optionalNumber(value: unknown, name: string): number | undefined {
  if (value === undefined) return undefined;
  const number = typeof value === 'number' ? value : Number(value);
  if (!Number.isSafeInteger(number) || number < 1) throw new ArtifactPilotError('bad_input', `${name} must be a positive integer`);
  return number;
}

async function readJson(value: unknown, name: string): Promise<unknown> {
  if (typeof value !== 'string') {
    if (value && typeof value === 'object' && !Array.isArray(value)) return value;
    throw new ArtifactPilotError('bad_input', `${name} must be a JSON object or file path`);
  }
  const data = await fs.readFile(value, 'utf8');
  if (Buffer.byteLength(data, 'utf8') > 16 * 1024 * 1024) throw new ArtifactPilotError('limit_exceeded', `${name} exceeds the JSON size limit`);
  try {
    return JSON.parse(data) as unknown;
  } catch {
    throw new ArtifactPilotError('bad_input', `${name} contains invalid JSON`);
  }
}

function checkExit(report: ArtifactReport): number {
  const required = report.checks.filter((check) => check.required);
  if (required.some((check) => check.status === 'failed')) return 1;
  if (required.some((check) => check.status !== 'passed' && check.status !== 'not_applicable')) return 2;
  return 0;
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw new ArtifactPilotError('cancelled', 'Request was cancelled');
}

async function runCommand(command: string, args: Record<string, unknown>, signal?: AbortSignal): Promise<CommandResult> {
  throwIfAborted(signal);
  if (command === 'inspect' || command === 'plan' || command === 'sbom') {
    const options: InspectOptions = {
      path: requiredString(args.path, 'path'),
      ...(args.target !== undefined ? { target: args.target as Target } : {}),
      ...(args.jobNonce !== undefined ? { jobNonce: requiredString(args.jobNonce, 'jobNonce') } : {}),
      ...(args.maxBytes !== undefined ? { maxBytes: optionalNumber(args.maxBytes, 'maxBytes') } : {}),
      ...(args.summaryBytes !== undefined ? { summaryBytes: optionalNumber(args.summaryBytes, 'summaryBytes') } : {}),
      ...(args.now !== undefined ? { now: requiredString(args.now, 'now') } : {}),
      ...(args.sourceDateEpoch !== undefined ? { sourceDateEpoch: args.sourceDateEpoch as string | number } : {}),
      ...(args.timeoutMs !== undefined ? { timeoutMs: optionalNumber(args.timeoutMs, 'timeoutMs') } : {}),
    };
    const inspection = await inspectArtifact(options);
    throwIfAborted(signal);
    if (command === 'inspect') return { result: inspection, exitCode: checkExit(inspection) };
    if (command === 'sbom') return { result: createSbom(inspection), exitCode: checkExit(inspection) };
    const plan = planVerification(inspection, args.target === undefined ? inspection.target : args.target as Target);
    return { result: plan, exitCode: checkExit(plan) };
  }
  if (command === 'verify-attestation') {
    const envelope = await readJson(args.envelope, 'envelope') as DsseEnvelope;
    const report = await readJson(args.report, 'report') as ArtifactReport;
    const anchorValue = await readJson(args.anchor, 'anchor');
    const trustAnchors = (Array.isArray(anchorValue) ? anchorValue : [anchorValue]) as TrustAnchor[];
    const verification = verifyAttestation({
      envelope,
      subject: report.subject,
      trustAnchors,
      ...(args.predicateType !== undefined ? { allowedPredicateTypes: [requiredString(args.predicateType, 'predicateType')] } : {}),
    });
    return { result: verification, exitCode: verification.exitCode };
  }
  if (command === 'evaluate') {
    const report = await readJson(args.report, 'report') as ArtifactReport;
    if (!report || report.schemaVersion !== 1) throw new ArtifactPilotError('bad_input', 'report must use schemaVersion 1');
    if (args.policy === undefined) {
      return { result: { schemaVersion: 1, type: 'error', error: { code: 'acceptance_policy_required', message: 'An explicit acceptance policy is required' } }, exitCode: 2 };
    }
    const policy = await readJson(args.policy, 'policy') as AcceptancePolicy;
    const importedValue = args.evidence === undefined ? undefined : await readJson(args.evidence, 'evidence');
    const importedEvidence = Array.isArray(importedValue) ? importedValue as EvidenceEvent[] : importedValue && typeof importedValue === 'object' && Array.isArray((importedValue as { events?: unknown[] }).events) ? (importedValue as { events: EvidenceEvent[] }).events : undefined;
    const evaluation = await evaluateEvidence({
      report,
      policy,
      jobNonce: args.jobNonce === undefined ? report.jobNonce : requiredString(args.jobNonce, 'jobNonce'),
      ...(importedEvidence ? { importedEvidence } : {}),
      ...(args.summaryBytes !== undefined ? { summaryBytes: optionalNumber(args.summaryBytes, 'summaryBytes') } : {}),
    });
    throwIfAborted(signal);
    return { result: evaluation, exitCode: evaluation.exitCode };
  }
  if (command === 'diff') {
    const before = await readJson(args.before, 'before') as ArtifactReport | EvaluationReport;
    const after = await readJson(args.after, 'after') as ArtifactReport | EvaluationReport;
    return { result: diffReports(before, after), exitCode: 0 };
  }
  if (command === 'doctor') {
    return {
      result: {
        schemaVersion: 1,
        type: 'doctor',
        node: process.version,
        platform: process.platform,
        architecture: process.arch,
        network: 'not_used',
        compression: { gzip: true, brotli: true, xz: 'unsupported_in_core', zstd: 'unsupported_in_core' },
        optionalTools: [
          { name: 'apksigner', status: 'not_used', reason: 'trusted host must provide a verified absolute tool path' },
          { name: 'wine', status: 'not_used', reason: 'Wine is not native Windows evidence' },
          { name: 'real-sandbox', status: 'blocked', reason: 'no trusted executor configured' },
        ],
        targetPresets: targetPresets().map((target) => target.id),
      },
      exitCode: 0,
    };
  }
  if (command === 'help') {
    return { result: { schemaVersion: 1, type: 'help', commands: ['inspect', 'plan', 'evaluate', 'diff', 'doctor', 'sbom', 'verify-attestation', 'jsonl'], jsonl: '{"id":"req-1","command":"inspect","args":{"path":"artifact.deb"}}' }, exitCode: 0 };
  }
  throw new ArtifactPilotError('unknown_command', `Unknown command: ${command}`);
}

function parseArgv(argv: string[]): { command: string; args: Record<string, unknown> } {
  const command = argv[0] ?? 'help';
  const positionals: string[] = [];
  const options: Record<string, unknown> = {};
  for (let index = 1; index < argv.length; index += 1) {
    const token = argv[index];
    if (token?.startsWith('--')) {
      const equal = token.indexOf('=');
      const key = equal >= 0 ? token.slice(2, equal) : token.slice(2);
      const value = equal >= 0 ? token.slice(equal + 1) : argv[++index];
      if (value === undefined) throw new ArtifactPilotError('bad_input', `Option --${key} requires a value`);
      options[key.replace(/-([a-z])/g, (_, letter: string) => letter.toUpperCase())] = value;
    } else {
      positionals.push(token);
    }
  }
  if (command === 'inspect' || command === 'plan' || command === 'sbom') {
    if (positionals[0]) options.path = positionals[0];
  } else if (command === 'verify-attestation') {
    if (positionals[0]) options.envelope = positionals[0];
  } else if (command === 'evaluate') {
    if (positionals[0]) options.report = positionals[0];
  } else if (command === 'diff') {
    if (positionals[0]) options.before = positionals[0];
    if (positionals[1]) options.after = positionals[1];
  }
  return { command, args: options };
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  let parsed: { command: string; args: Record<string, unknown> };
  try {
    parsed = parseArgv(argv);
  } catch (error) {
    const reported = errorReport(error);
    process.stdout.write(`${JSON.stringify({ schemaVersion: 1, type: 'error', error: reported })}\n`);
    process.stderr.write(`artifactpilot: ${reported.code}\n`);
    return 3;
  }
  if (parsed.command === 'jsonl') {
    const lines = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    await runJsonl(lines, async (request, signal) => runCommand(request.command, request.args ?? {}, signal), (value) => process.stdout.write(`${JSON.stringify(value)}\n`));
    return 0;
  }
  try {
    const completed = await runCommand(parsed.command, parsed.args);
    process.stdout.write(`${JSON.stringify(completed.result)}\n`);
    return completed.exitCode;
  } catch (error) {
    const reported = errorReport(error);
    process.stdout.write(`${JSON.stringify({ schemaVersion: 1, type: 'error', error: reported })}\n`);
    process.stderr.write(`artifactpilot: ${reported.code}\n`);
    return error instanceof ArtifactPilotError && ['cancelled', 'timeout'].includes(error.code) ? 2 : 3;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.exitCode = await main();
}
