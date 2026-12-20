import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { zip } from '../fixtures/generate.mjs';

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const releaseDirectory = path.join(repository, 'release');
const temporary = await fs.mkdtemp(path.join(os.tmpdir(), 'artifactpilot-release-'));
const log = [];
const commands = [];

async function run(command, args, cwd = repository) {
  const display = [command, ...args].join(' ');
  const safe = (text) => text.replaceAll(repository, '<repo>').replaceAll(temporary, '<tmp>');
  const safeDisplay = safe(display);
  const safeCwd = cwd === repository ? '<repo>' : cwd.startsWith(temporary) ? `<tmp>${cwd.slice(temporary.length)}` : cwd;
  const result = await new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
  commands.push({ command: safeDisplay, cwd: safeCwd, exitCode: result.code });
  log.push(`$ ${safeDisplay}\n exit=${result.code}\n${safe(result.stdout)}${safe(result.stderr)}`);
  if (result.code !== 0) {
    await fs.writeFile(path.join(releaseDirectory, 'verification.log'), log.join('\n'));
    throw new Error(`Command failed: ${display}\n${result.stderr}`);
  }
  return result;
}

async function collect(directory, base = directory, excluded = new Set()) {
  const entries = await fs.readdir(directory, { withFileTypes: true });
  const files = [];
  for (const entry of entries.sort((left, right) => left.name.localeCompare(right.name))) {
    if (entry.isDirectory() && excluded.has(entry.name)) continue;
    const absolute = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...await collect(absolute, base, excluded));
    else if (entry.isFile()) files.push({ name: path.relative(base, absolute).split(path.sep).join('/'), data: await fs.readFile(absolute) });
  }
  return files;
}

async function makeZip(destination, files) {
  await fs.writeFile(destination, zip(files.map((file) => ({ name: file.name, data: file.data }))));
}

async function extract(archive, destination) {
  await fs.mkdir(destination, { recursive: true });
  await run('unzip', ['-q', archive, '-d', destination]);
}

async function sha256(file) {
  return crypto.createHash('sha256').update(await fs.readFile(file)).digest('hex');
}

await fs.mkdir(releaseDirectory, { recursive: true });
for (const name of ['ArtifactPilot-v1.0.0-source.zip', 'ArtifactPilot-v1.0.0-dist.zip', 'ArtifactPilot-v1.0.0-evidence.zip', 'results.json', 'verification.log', 'consumer-results.json', 'clean-verification.log', 'manifest.json', 'SHA256SUMS.txt']) {
  await fs.rm(path.join(releaseDirectory, name), { force: true });
}

await run('npm', ['ci', '--ignore-scripts']);
await run('npm', ['run', 'build']);
await run('npm', ['test']);
await run(process.execPath, ['oracle/oracle.mjs']);
await run(process.execPath, ['scripts/benchmark.mjs']);
await run(process.execPath, ['scripts/fuzz.mjs']);

const sourceFiles = (await collect(repository, repository, new Set(['.git', 'node_modules', 'dist', 'release']))).filter((file) => {
  const first = file.name.split('/')[0];
  if (['.git', 'node_modules', 'dist', 'release', 'fixtures'].includes(first) && !(first === 'fixtures' && file.name === 'fixtures/generate.mjs')) return false;
  if (first === 'oracle' && !['oracle/oracle.mjs'].includes(file.name)) return false;
  if (first === 'scripts' && !['scripts/benchmark.mjs', 'scripts/fuzz.mjs', 'scripts/release.mjs'].includes(file.name)) return false;
  return !['scripts/benchmark-results.json', 'scripts/fuzz-results.json'].includes(file.name);
});
const sourceArchive = path.join(releaseDirectory, 'ArtifactPilot-v1.0.0-source.zip');
await makeZip(sourceArchive, sourceFiles);

const distFiles = [];
for (const name of ['dist', 'schemas']) distFiles.push(...await collect(path.join(repository, name), repository));
for (const name of ['package.json', 'package-lock.json', 'README.md', 'AUDIT.md', 'LIMITATIONS.md', 'THREAT-MODEL.md', 'INTEGRATION.md', 'LICENSE']) {
  distFiles.push({ name, data: await fs.readFile(path.join(repository, name)) });
}
const distArchive = path.join(releaseDirectory, 'ArtifactPilot-v1.0.0-dist.zip');
await makeZip(distArchive, distFiles);

const cleanSource = path.join(temporary, 'clean-source');
await extract(sourceArchive, cleanSource);
await run('npm', ['ci', '--ignore-scripts'], cleanSource);
await run('npm', ['run', 'build'], cleanSource);
await run('npm', ['test'], cleanSource);
await run(process.execPath, ['oracle/oracle.mjs'], cleanSource);
await run(process.execPath, ['scripts/fuzz.mjs'], cleanSource);

const cleanDist = path.join(temporary, 'clean-dist');
await extract(distArchive, cleanDist);
await run(process.execPath, [path.join(cleanDist, 'dist', 'cli.js'), 'doctor'], cleanDist);

const packDestination = path.join(temporary, 'pack');
await fs.mkdir(packDestination, { recursive: true });
const packed = await run('npm', ['pack', '--ignore-scripts', '--pack-destination', packDestination]);
const tarball = packed.stdout.trim().split('\n').at(-1);
const consumer = path.join(temporary, 'consumer');
await fs.mkdir(consumer, { recursive: true });
await fs.writeFile(path.join(consumer, 'package.json'), JSON.stringify({ name: 'artifactpilot-external-consumer', version: '1.0.0', private: true, type: 'module', files: ['index.mjs', 'index.ts'] }, null, 2));
await run('npm', ['install', '--ignore-scripts', path.join(packDestination, tarball)], consumer);
await fs.writeFile(path.join(consumer, 'synthetic.bin'), 'external consumer synthetic bytes');
await fs.writeFile(path.join(consumer, 'index.mjs'), `import { inspectArtifact, schemaVersion, createSbom, verifyAttestation } from 'artifactpilot';\nconst report = await inspectArtifact({ path: 'synthetic.bin' });\nif (schemaVersion !== 1 || report.subject.kind !== 'unknown') throw new Error('ESM consumer failed');\nif (createSbom(report).bomFormat !== 'CycloneDX' || typeof verifyAttestation !== 'function') throw new Error('Enhanced exports failed');\nconsole.log(JSON.stringify({ schemaVersion, kind: report.subject.kind, sbom: 'CycloneDX' }));\n`);
await fs.writeFile(path.join(consumer, 'index.ts'), `import { inspectArtifact, createSbom, verifyAttestation, type ArtifactReport, type SbomReport, type AttestationResult } from 'artifactpilot';\nconst report: ArtifactReport = await inspectArtifact({ path: 'synthetic.bin' });\nconst sbom: SbomReport = createSbom(report);\nconst attestationType: AttestationResult['type'] = 'attestation-verification';\nvoid report;\nvoid sbom;\nvoid verifyAttestation;\nvoid attestationType;\n`);
await fs.writeFile(path.join(consumer, 'tsconfig.json'), JSON.stringify({ compilerOptions: { target: 'ES2022', module: 'NodeNext', moduleResolution: 'NodeNext', strict: true, noEmit: true, skipLibCheck: true }, include: ['index.ts'] }, null, 2));
await run(process.execPath, ['index.mjs'], consumer);
await run(path.join(consumer, 'node_modules', '.bin', 'artifactpilot'), ['doctor'], consumer);
await run(path.join(repository, 'node_modules', '.bin', 'tsc'), ['-p', 'tsconfig.json'], consumer);
await run('npm', ['pack', '--ignore-scripts', '--pack-destination', packDestination], consumer);

const oracleResults = JSON.parse(await fs.readFile(path.join(repository, 'oracle', 'results.json'), 'utf8'));
const benchmarkResults = JSON.parse(await fs.readFile(path.join(repository, 'scripts', 'benchmark-results.json'), 'utf8'));
const consumerResults = {
  schemaVersion: 1,
  esm: 'passed',
  cli: 'passed',
  types: 'passed',
  npmPack: 'passed',
  distWithoutRecompiling: 'passed',
  node: process.version,
  platform: process.platform,
};
await fs.writeFile(path.join(releaseDirectory, 'consumer-results.json'), JSON.stringify(consumerResults, null, 2) + '\n');
const cleanVerification = {
  schemaVersion: 1,
  cleanSourceExtraction: 'passed',
  cleanSourceNpmCi: 'passed',
  cleanSourceBuild: 'passed',
  cleanSourceTests: 'passed',
  cleanSourceOracle: 'passed',
  cleanDistExtraction: 'passed',
  distCliWithoutRecompiling: 'passed',
  externalConsumer: consumerResults,
  commands,
};
await fs.writeFile(path.join(releaseDirectory, 'clean-verification.log'), JSON.stringify(cleanVerification, null, 2) + '\n');
const results = {
  schemaVersion: 1,
  generatedAt: process.env.SOURCE_DATE_EPOCH ? new Date(Number(process.env.SOURCE_DATE_EPOCH) * 1000).toISOString() : new Date().toISOString(),
  node: process.version,
  platform: process.platform,
  architecture: process.arch,
  oracle: oracleResults.summary,
  fuzz: JSON.parse(await fs.readFile(path.join(repository, 'scripts', 'fuzz-results.json'), 'utf8')),
  benchmark: benchmarkResults.artifacts,
  cleanVerification,
  consumer: consumerResults,
  blocked: ['Real disposable sandbox DEB lifecycle: no trusted executor configured', 'Trusted APK signature verification and Android emulator lifecycle', 'Native Windows and Wine-independent runtime proof', 'XZ/Zstandard/bzip2 core decoding'],
  partial: ['Binary Android manifest metadata is limited', 'Cold benchmark is process-local rather than a fresh OS process cold start'],
  archives: ['ArtifactPilot-v1.0.0-source.zip', 'ArtifactPilot-v1.0.0-dist.zip', 'ArtifactPilot-v1.0.0-evidence.zip'],
};
await fs.writeFile(path.join(releaseDirectory, 'results.json'), JSON.stringify(results, null, 2) + '\n');
await fs.writeFile(path.join(releaseDirectory, 'verification.log'), log.join('\n'));

const evidenceFiles = [];
for (const name of ['oracle/results.json', 'oracle/verification.log', 'scripts/benchmark-results.json', 'scripts/fuzz-results.json', 'release/results.json', 'release/verification.log', 'release/consumer-results.json', 'release/clean-verification.log']) {
  evidenceFiles.push({ name, data: await fs.readFile(path.join(repository, name)) });
}
const evidenceArchive = path.join(releaseDirectory, 'ArtifactPilot-v1.0.0-evidence.zip');
await makeZip(evidenceArchive, evidenceFiles);

const manifestFiles = ['ArtifactPilot-v1.0.0-source.zip', 'ArtifactPilot-v1.0.0-dist.zip', 'ArtifactPilot-v1.0.0-evidence.zip', 'results.json', 'verification.log', 'consumer-results.json', 'clean-verification.log'];
const manifest = { schemaVersion: 1, files: {} };
for (const name of manifestFiles) manifest.files[name] = { sha256: await sha256(path.join(releaseDirectory, name)) };
await fs.writeFile(path.join(releaseDirectory, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
const sumLines = [];
for (const name of [...manifestFiles, 'manifest.json'].sort()) sumLines.push(`${await sha256(path.join(releaseDirectory, name))}  ${name}`);
const sums = sumLines.join('\n') + '\n';
await fs.writeFile(path.join(releaseDirectory, 'SHA256SUMS.txt'), sums);
console.log(JSON.stringify({ releaseDirectory, archives: results.archives, oracle: results.oracle, consumer: consumerResults }, null, 2));
await fs.rm(temporary, { recursive: true, force: true });
