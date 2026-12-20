import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { generateKeyPairSync, sign } from 'node:crypto';

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(repository, 'dist', 'cli.js');
const schemaDirectory = path.join(repository, 'schemas');
const schemaNames = ['subject', 'check', 'evidence', 'report', 'policy', 'evaluation', 'sbom', 'attestation'];
const schemas = new Map();
const records = [];
const mutations = [];
let root;

function run(command, args, input) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
    if (input !== undefined) child.stdin.write(input);
    child.stdin.end();
  });
}

async function cliJson(args, input) {
  const raw = await run(process.execPath, [cli, ...args], input);
  let value;
  try {
    value = JSON.parse(raw.stdout);
  } catch {
    value = { parseError: true, stdout: raw.stdout };
  }
  return { ...raw, value };
}

function record(id, adapter, expected, actual, raw = {}, negative = false) {
  const passed = expected === actual;
  const entry = { id, adapter, expected, actual, passed, negative, raw: { exitCode: raw.code, stdoutBytes: raw.stdout?.length ?? 0, stderr: raw.stderr ?? '' } };
  records.push(entry);
  return passed;
}

function validate(value, schemaName, location = '$') {
  const schema = typeof schemaName === 'string' ? schemas.get(schemaName) : schemaName;
  if (!schema) throw new Error(`Unknown schema ${String(schemaName)}`);
  if (schema.$ref) {
    const reference = schema.$ref.replace(/^\.\//, '').replace(/\.json$/, '');
    return validate(value, reference, location);
  }
  if (schema.const !== undefined && value !== schema.const) throw new Error(`${location}: const mismatch`);
  if (schema.enum && !schema.enum.includes(value)) throw new Error(`${location}: enum mismatch`);
  if (schema.type === 'object') {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${location}: object expected`);
    for (const key of schema.required ?? []) if (!(key in value)) throw new Error(`${location}: missing ${key}`);
    if (schema.additionalProperties === false) {
      for (const key of Object.keys(value)) if (!schema.properties?.[key]) throw new Error(`${location}: additional ${key}`);
    }
    for (const [key, child] of Object.entries(schema.properties ?? {})) if (key in value) validate(value[key], child.$ref ? child.$ref.replace(/^\.\//, '').replace(/\.json$/, '') : child, `${location}.${key}`);
  } else if (schema.type === 'array') {
    if (!Array.isArray(value)) throw new Error(`${location}: array expected`);
    if (schema.minItems && value.length < schema.minItems) throw new Error(`${location}: too few items`);
    if (schema.uniqueItems && new Set(value.map((item) => JSON.stringify(item))).size !== value.length) throw new Error(`${location}: duplicate items`);
    if (schema.items) for (let index = 0; index < value.length; index += 1) validate(value[index], schema.items.$ref ? schema.items.$ref.replace(/^\.\//, '').replace(/\.json$/, '') : schema.items, `${location}[${index}]`);
  } else if (schema.type === 'string') {
    if (typeof value !== 'string') throw new Error(`${location}: string expected`);
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) throw new Error(`${location}: pattern mismatch`);
  } else if (schema.type === 'integer' && !Number.isInteger(value)) {
    throw new Error(`${location}: integer expected`);
  } else if (schema.type === 'boolean' && typeof value !== 'boolean') {
    throw new Error(`${location}: boolean expected`);
  }
}

async function inspect(file, args = []) {
  const result = await cliJson(['inspect', file, ...args]);
  if (!result.value?.checks) throw new Error(`Inspection failed for ${file}: ${result.stdout}`);
  validate(result.value, 'report');
  return result;
}

function checkById(report, id) {
  const check = report.checks.find((candidate) => candidate.id === id);
  if (!check) throw new Error(`Missing check ${id}`);
  return check;
}

function oraclePae(payloadType, payload) {
  const type = Buffer.from(payloadType, 'utf8');
  const space = Buffer.from(' ', 'ascii');
  return Buffer.concat([Buffer.from('DSSEv1', 'ascii'), space, Buffer.from(String(type.length), 'ascii'), space, type, space, Buffer.from(String(payload.length), 'ascii'), space, payload]);
}

async function writeJson(name, value) {
  const destination = path.join(root, name);
  await fs.writeFile(destination, JSON.stringify(value));
  return destination;
}

async function mutation(name, plan, policy, mutate, expectedCode) {
  const changed = structuredClone(plan);
  const evidence = mutate(changed);
  const reportPath = await writeJson(`mutation-${name}.json`, changed);
  const args = ['evaluate', reportPath, '--policy', policy];
  if (name === 'wrong-job-nonce') args.push('--job-nonce', 'wrong-nonce');
  if (evidence) {
    const evidencePath = await writeJson(`mutation-${name}-evidence.json`, evidence);
    args.push('--evidence', evidencePath);
  }
  const result = await cliJson(args);
  const detected = expectedCode === undefined ? result.value?.status !== 'passed' : result.code === expectedCode || result.value?.error?.code === expectedCode;
  mutations.push({ name, detected, survived: !detected, raw: { exitCode: result.code, error: result.value?.error ?? null, status: result.value?.status ?? null } });
  record(`mutation:${name}`, 'evidence-gates', true, detected, result);
}

async function main() {
  for (const name of schemaNames) {
    const schema = JSON.parse(await fs.readFile(path.join(schemaDirectory, `${name}.schema.json`), 'utf8'));
    schemas.set(name, schema);
    schemas.set(`${name}.schema`, schema);
  }
  root = await fs.mkdtemp(path.join(os.tmpdir(), 'artifactpilot-oracle-'));
  const generated = await run(process.execPath, [path.join(repository, 'fixtures', 'generate.mjs'), root]);
  if (generated.code !== 0) throw new Error(`Fixture generation failed: ${generated.stderr}`);
  const file = (name) => path.join(root, name);

  const deb = await inspect(file('valid.deb'));
  record('deb:valid-exit', 'deb', 0, deb.code, deb);
  record('deb:identity', 'deb', 'passed', checkById(deb.value, 'deb:identity').status, deb);
  record('deb:structure', 'deb', 'passed', checkById(deb.value, 'deb:structure').status, deb);
  record('deb:dependencies-unknown', 'deb', 'unknown', checkById(deb.value, 'deb:dependencies').status, deb);
  record('deb:sha256', 'deb', true, /^[0-9a-f]{64}$/.test(deb.value.subject.sha256), deb);
  record('deb:no-absolute-path', 'deb', false, deb.stdout.includes(root), deb);
  const unsafeDeb = await inspect(file('unsafe.deb'));
  record('deb:unsafe', 'deb', 'unsafe_data_archive_entries', checkById(unsafeDeb.value, 'deb:structure').reasonCode, unsafeDeb, true);
  const missingDeb = await inspect(file('missing-control.deb'));
  record('deb:missing-control', 'deb', 'failed', checkById(missingDeb.value, 'deb:structure').status, missingDeb, true);
  const corruptDeb = await inspect(file('corrupt.deb'));
  record('deb:corrupt', 'deb', 'failed', checkById(corruptDeb.value, 'deb:structure').status, corruptDeb, true);
  const xzDeb = await inspect(file('xz.deb'));
  record('deb:xz-blocked', 'deb', 'unsupported_compression', checkById(xzDeb.value, 'deb:structure').reasonCode, xzDeb);
  const invalidDeb = await inspect(file('invalid.deb'));
  record('deb:invalid-ar', 'deb', 'failed', checkById(invalidDeb.value, 'deb:identity').status, invalidDeb, true);
  await fs.copyFile(file('valid.deb'), file('misleading.apk'));
  const misleading = await inspect(file('misleading.apk'));
  record('deb:mislabeled-apk', 'deb', 'failed', checkById(misleading.value, 'apk:identity').status, misleading, true);
  await fs.copyFile(file('valid.deb'), file('fișier cu spații.deb'));
  const unicodeDeb = await inspect(file('fișier cu spații.deb'));
  record('deb:unicode-path', 'deb', 'fișier cu spații.deb', unicodeDeb.value.subject.path, unicodeDeb);
  record('deb:renamed-same-hash', 'deb', deb.value.subject.sha256, unicodeDeb.value.subject.sha256, unicodeDeb);

  const apk = await inspect(file('valid.apk'));
  record('apk:valid-exit', 'apk', 0, apk.code, apk);
  record('apk:package', 'apk', 'ro.example.synthetic', checkById(apk.value, 'apk:identity').details.package, apk);
  record('apk:abi', 'apk', 'arm64-v8a', checkById(apk.value, 'apk:dependencies:sdk_abi').details.abis[0], apk);
  record('apk:unsigned', 'apk', 'no_signature_present', checkById(apk.value, 'apk:structure:signature').reasonCode, apk);
  const binaryApk = await inspect(file('binary-manifest.apk'));
  record('apk:binary-manifest', 'apk', 'ro.example.binary', checkById(binaryApk.value, 'apk:identity').details.package, binaryApk);
  const signedApk = await inspect(file('signed.apk'));
  record('apk:signed-blocked', 'apk', 'blocked', checkById(signedApk.value, 'apk:structure:signature').status, signedApk);
  for (const [name, reason] of [['unsafe.apk', 'unsafe_zip_entries'], ['duplicate.apk', 'duplicate_zip_entries'], ['collision.apk', 'case_unicode_collisions'], ['corrupt.apk', 'crc_mismatch']]) {
    const result = await inspect(file(name));
    record(`apk:${name}`, 'apk', reason, checkById(result.value, 'apk:structure').reasonCode, result, true);
  }
  for (const name of ['encrypted.apk', 'unsupported.apk']) {
    const result = await inspect(file(name));
    record(`apk:${name}`, 'apk', 'blocked', checkById(result.value, 'apk:structure').status, result);
  }
  const invalidApk = await inspect(file('invalid.apk'));
  record('apk:invalid', 'apk', 'failed', checkById(invalidApk.value, 'apk:identity').status, invalidApk, true);

  const exe = await inspect(file('valid.exe'));
  record('exe:machine', 'exe', 'x64', checkById(exe.value, 'exe:identity').details.machine, exe);
  record('exe:structure', 'exe', 'passed', checkById(exe.value, 'exe:structure').status, exe);
  const signedExe = await inspect(file('signed.exe'));
  record('exe:signed-blocked', 'exe', 'blocked', checkById(signedExe.value, 'exe:structure:signature').status, signedExe);
  for (const name of ['truncated.exe', 'invalid.exe']) {
    const result = await inspect(file(name));
    record(`exe:${name}`, 'exe', 'failed', checkById(result.value, 'exe:identity').status, result, true);
  }

  const appimage = await inspect(file('valid.AppImage'));
  record('appimage:identity', 'appimage', 'passed', checkById(appimage.value, 'appimage:identity').status, appimage);
  record('appimage:structure', 'appimage', 'passed', checkById(appimage.value, 'appimage:structure').status, appimage);
  record('appimage:no-exec-limitation', 'appimage', true, appimage.value.limitations.some((line) => line.includes('--appimage-extract')), appimage);
  const noIndicator = await inspect(file('no-indicator.AppImage'));
  record('appimage:indicator-blocked', 'appimage', 'blocked', checkById(noIndicator.value, 'appimage:structure').status, noIndicator);
  const invalidAppimage = await inspect(file('invalid.AppImage'));
  record('appimage:invalid', 'appimage', 'failed', checkById(invalidAppimage.value, 'appimage:identity').status, invalidAppimage, true);

  const zip = await inspect(file('valid.zip'));
  record('zip:valid', 'zip', 'passed', checkById(zip.value, 'zip:structure').status, zip);
  record('zip:unicode-entry-count', 'zip', 2, checkById(zip.value, 'zip:identity').details.entries, zip);
  const zip64 = await inspect(file('zip64.zip'));
  record('zip:zip64', 'zip', true, checkById(zip64.value, 'zip:identity').details.zip64, zip64);
  for (const [name, reason] of [['unsafe.zip', 'unsafe_zip_entries'], ['duplicate.zip', 'duplicate_zip_entries'], ['collision.zip', 'case_unicode_collisions'], ['corrupt.zip', 'crc_mismatch']]) {
    const result = await inspect(file(name));
    record(`zip:${name}`, 'zip', reason, checkById(result.value, 'zip:structure').reasonCode, result, true);
  }
  for (const name of ['encrypted.zip', 'unsupported.zip', 'bomb.zip']) {
    const result = await inspect(file(name));
    record(`zip:${name}`, 'zip', 'blocked', checkById(result.value, 'zip:structure').status, result);
  }
  const webPackage = await inspect(file('web-package.zip'));
  record('zip:web-package', 'zip', 'passed', checkById(webPackage.value, 'zip:structure:web').status, webPackage);
  const webMissing = await inspect(file('web-missing.zip'));
  record('zip:web-missing', 'zip', 'missing_web_references', checkById(webMissing.value, 'zip:structure:web').reasonCode, webMissing, true);

  const web = await inspect(file('web site română'));
  record('web:kind', 'web', 'web', web.value.subject.kind, web);
  record('web:tree-digest', 'web', web.value.subject.sha256, web.value.subject.treeSha256, web);
  record('web:unicode-path', 'web', 'web site română', web.value.subject.path, web);
  record('web:structure', 'web', 'passed', checkById(web.value, 'web:structure').status, web);
  const brokenWeb = await inspect(file('web broken'));
  record('web:broken', 'web', 'failed', checkById(brokenWeb.value, 'web:structure').status, brokenWeb, true);
  record('web:remote-not-followed', 'web', true, brokenWeb.value.warnings.some((warning) => warning.includes('remote')), brokenWeb);
  record('web:symlink-unsafe', 'web', true, checkById(brokenWeb.value, 'web:structure').details.unsafeEntries.includes('link.html'), brokenWeb, true);
  const unknown = await inspect(file('unknown.bin'));
  record('unknown:blocked', 'unknown', 'blocked', checkById(unknown.value, 'unknown:structure').status, unknown);

  const planResult = await cliJson(['plan', file('valid.deb'), '--target', 'ubuntu-22.04-x64']);
  validate(planResult.value, 'report');
  record('cli:plan-incomplete', 'cli', 2, planResult.code, planResult);
  record('cli:plan-steps', 'cli', true, Array.isArray(planResult.value.steps) && planResult.value.steps.length >= 5, planResult);
  const planPath = await writeJson('plan.json', planResult.value);
  const policy = { schemaVersion: 1, id: 'oracle-policy', requiredStages: ['identity', 'structure', 'dependencies', 'install', 'launch', 'smoke', 'uninstall'], allowNotApplicable: false, requireTrustedRuntime: true };
  const policyPath = await writeJson('policy.json', policy);
  const structuralPolicyPath = await writeJson('structural-policy.json', { schemaVersion: 1, id: 'oracle-structural', requiredStages: ['identity', 'structure'], allowNotApplicable: false, requireTrustedRuntime: true });
  const noPolicy = await cliJson(['evaluate', planPath]);
  record('cli:policy-required', 'cli', 'acceptance_policy_required', noPolicy.value?.error?.code, noPolicy);
  const evaluation = await cliJson(['evaluate', planPath, '--policy', policyPath]);
  validate(evaluation.value, 'evaluation');
  record('cli:evaluate-incomplete', 'cli', 2, evaluation.code, evaluation);
  const diff = await cliJson(['diff', planPath, planPath]);
  record('cli:diff', 'cli', 0, diff.code, diff);
  record('cli:diff-unchanged', 'cli', true, diff.value.unchangedChecks.length > 0 && diff.value.changedChecks.length === 0, diff);
  const doctor = await cliJson(['doctor']);
  record('cli:doctor-offline', 'cli', 'not_used', doctor.value.network, doctor);
  record('cli:doctor-optional-tools', 'cli', true, doctor.value.optionalTools.some((tool) => tool.name === 'apksigner' && tool.status === 'not_used'), doctor);
  const sbomResult = await cliJson(['sbom', file('valid.deb'), '--source-date-epoch', '0']);
  validate(sbomResult.value, 'sbom');
  record('cli:sbom', 'cli', 'CycloneDX', sbomResult.value.bomFormat, sbomResult);
  const reproducibleA = await cliJson(['inspect', file('valid.deb'), '--source-date-epoch', '0']);
  const reproducibleB = await cliJson(['inspect', file('valid.deb'), '--source-date-epoch', '0']);
  record('cli:reproducible', 'cli', true, reproducibleA.stdout === reproducibleB.stdout, reproducibleA);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const payloadType = 'application/vnd.in-toto+json';
  const statement = {
    _type: 'https://in-toto.io/Statement/v1',
    subject: [{ name: deb.value.subject.path, digest: { sha256: deb.value.subject.sha256 } }],
    predicateType: 'https://slsa.dev/provenance/v1',
    predicate: { buildDefinition: { builder: { id: 'https://builder.example/oracle' } } },
  };
  const payload = Buffer.from(JSON.stringify(statement));
  const envelope = {
    payload: payload.toString('base64'),
    payloadType,
    signatures: [{ keyid: 'oracle-key', sig: sign(null, oraclePae(payloadType, payload), privateKey).toString('base64') }],
  };
  const anchor = { keyid: 'oracle-key', publicKey: publicKey.export({ type: 'spki', format: 'pem' }) };
  const attestationReportPath = await writeJson('attestation-report.json', deb.value);
  const envelopePath = await writeJson('envelope.json', envelope);
  const anchorPath = await writeJson('anchor.json', anchor);
  const attestation = await cliJson(['verify-attestation', envelopePath, '--report', attestationReportPath, '--anchor', anchorPath]);
  validate(attestation.value, 'attestation');
  record('cli:attestation-valid', 'cli', 'passed', attestation.value.status, attestation);
  const tamperedEnvelope = structuredClone(envelope);
  const signatureBytes = Buffer.from(tamperedEnvelope.signatures[0].sig, 'base64');
  signatureBytes[0] ^= 1;
  tamperedEnvelope.signatures[0].sig = signatureBytes.toString('base64');
  const tamperedPath = await writeJson('tampered-envelope.json', tamperedEnvelope);
  const tamperedAttestation = await cliJson(['verify-attestation', tamperedPath, '--report', attestationReportPath, '--anchor', anchorPath]);
  record('cli:attestation-tampered', 'cli', 'signature_verification_failed', tamperedAttestation.value.errorCode, tamperedAttestation, true);
  const bad = await cliJson(['inspect', file('does-not-exist')]);
  record('cli:bad-input', 'cli', 3, bad.code, bad, true);
  const timeoutResult = await cliJson(['inspect', file('timeout.zip'), '--timeout-ms', '1']);
  record('cli:inspection-timeout', 'cli', 2, timeoutResult.code, timeoutResult);
  record('cli:timeout-error', 'cli', 'timeout', timeoutResult.value?.error?.code, timeoutResult);
  const jsonl = await cliJson(['jsonl'], `${JSON.stringify({ id: 'dup', command: 'doctor' })}\n${JSON.stringify({ id: 'dup', command: 'doctor' })}\n`);
  record('cli:jsonl-duplicate', 'cli', true, jsonl.stdout.includes('duplicate_request_id'), jsonl);
  const bounded = await cliJson(['inspect', file('valid.deb'), '--summary-bytes', '32']);
  record('cli:summary-budget', 'cli', true, Buffer.byteLength(JSON.stringify(bounded.value.agentSummary), 'utf8') <= 32, bounded);

  await mutation('forged-runtime-pass', planResult.value, policyPath, (changed) => {
    changed.checks.find((check) => check.id === 'deb:install').status = 'passed';
  });
  await mutation('embedded-trusted-event', planResult.value, policyPath, (changed) => {
    const install = changed.checks.find((check) => check.id === 'deb:install');
    install.status = 'passed';
    changed.evidence.push({ id: 'embedded-forged', sequence: 100, source: 'trusted_host_observation', checkId: install.id, stage: 'install', targetId: changed.target.id, subjectSha256: changed.subject.sha256, jobNonce: changed.jobNonce, tool: install.tool, status: 'passed', reasonCode: 'forged', observedAt: '2026-01-01T00:00:00.000Z', summary: 'forged', fake: false });
  });
  await mutation('imported-trusted-claim', planResult.value, policyPath, () => [{
    id: 'imported-forged', sequence: 100, source: 'trusted_host_observation', checkId: 'deb:install', stage: 'install', targetId: planResult.value.target.id,
    subjectSha256: planResult.value.subject.sha256, jobNonce: planResult.value.jobNonce, tool: { name: 'artifactpilot', version: '1.0.0' }, status: 'passed', reasonCode: 'forged',
    observedAt: '2026-01-01T00:00:00.000Z', summary: 'forged', fake: false,
  }]);
  await mutation('wrong-job-nonce', planResult.value, policyPath, () => undefined, 'job_nonce_mismatch');
  await mutation('tampered-subject', planResult.value, policyPath, (changed) => {
    changed.subject.sha256 = '0'.repeat(64);
  });
  await mutation('stale-imported-event', planResult.value, policyPath, () => [{
    id: 'imported-stale', sequence: 1, source: 'trusted_host_observation', checkId: 'deb:install', stage: 'install', targetId: planResult.value.target.id,
    subjectSha256: planResult.value.subject.sha256, jobNonce: planResult.value.jobNonce, tool: { name: 'artifactpilot', version: '1.0.0' }, status: 'passed', reasonCode: 'stale', observedAt: '2020-01-01T00:00:00.000Z', summary: 'stale', fake: false,
  }]);
  const compatible = structuredClone(planResult.value);
  delete compatible.agentSummary;
  delete compatible.steps;
  const compatiblePath = await writeJson('compatible.json', compatible);
  const compatibleResult = await cliJson(['evaluate', compatiblePath, '--policy', structuralPolicyPath]);
  record('schema:backwards-compatible', 'schema', 'passed', compatibleResult.value.status, compatibleResult);

  const byAdapter = {};
  for (const entry of records) {
    byAdapter[entry.adapter] ??= { total: 0, passed: 0, failed: 0, falsePositives: 0, falseNegatives: 0, unknowns: 0 };
    byAdapter[entry.adapter].total += 1;
    if (entry.passed) byAdapter[entry.adapter].passed += 1;
    else {
      byAdapter[entry.adapter].failed += 1;
      if (entry.negative) byAdapter[entry.adapter].falsePositives += 1;
      else byAdapter[entry.adapter].falseNegatives += 1;
    }
  }
  const failed = records.filter((entry) => !entry.passed);
  const survived = mutations.filter((entry) => entry.survived);
  const results = {
    schemaVersion: 1,
    generatedAt: process.env.SOURCE_DATE_EPOCH ? new Date(Number(process.env.SOURCE_DATE_EPOCH) * 1000).toISOString() : new Date().toISOString(),
    node: process.version,
    platform: process.platform,
    architecture: process.arch,
    summary: { total: records.length, passed: records.length - failed.length, failed: failed.length, unknowns: 0, survivedMutations: survived.length, byAdapter },
    checks: records,
    mutationTests: mutations,
    falsePositives: records.filter((entry) => !entry.passed && entry.negative),
    falseNegatives: records.filter((entry) => !entry.passed && !entry.negative),
    unknowns: [],
  };
  await fs.writeFile(path.join(repository, 'oracle', 'results.json'), JSON.stringify(results, null, 2) + '\n');
  const log = records.map((entry) => `${entry.passed ? 'PASS' : 'FAIL'} ${entry.adapter} ${entry.id} expected=${JSON.stringify(entry.expected)} actual=${JSON.stringify(entry.actual)}`).join('\n') + `\nMutations survived: ${survived.map((entry) => entry.name).join(', ') || 'none'}\n`;
  await fs.writeFile(path.join(repository, 'oracle', 'verification.log'), log);
  if (failed.length > 0 || survived.length > 0) process.exitCode = 1;
  await fs.rm(root, { recursive: true, force: true });
}

await main();
