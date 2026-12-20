import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectArtifact } from '../dist/index.js';
import { generateFixtures, zip } from '../fixtures/generate.mjs';

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const root = await fs.mkdtemp(path.join(os.tmpdir(), 'artifactpilot-benchmark-'));
await generateFixtures(root);
const largePath = path.join(root, 'large-synthetic.zip');
const random = Buffer.alloc(4 * 1024 * 1024);
let state = 0x12345678;
for (let index = 0; index < random.length; index += 1) {
  state ^= state << 13;
  state ^= state >>> 17;
  state ^= state << 5;
  random[index] = state & 0xff;
}
await fs.writeFile(largePath, zip([{ name: 'large.bin', data: random, method: 0 }]));

function percentile(values, percentile) {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((left, right) => left - right);
  return sorted[Math.min(sorted.length - 1, Math.ceil((percentile / 100) * sorted.length) - 1)];
}

async function measure(file) {
  const durations = [];
  const rss = [];
  let bytes = 0;
  for (let iteration = 0; iteration < 6; iteration += 1) {
    const start = process.hrtime.bigint();
    const report = await inspectArtifact(file);
    const elapsed = Number(process.hrtime.bigint() - start) / 1e6;
    durations.push(elapsed);
    rss.push(process.memoryUsage().rss);
    bytes = report.subject.bytes;
  }
  return {
    bytes,
    coldMs: { p50: percentile(durations.slice(0, 1), 50), p95: percentile(durations.slice(0, 1), 95) },
    warmMs: { p50: percentile(durations.slice(1), 50), p95: percentile(durations.slice(1), 95) },
    allMs: durations,
    rssBytes: { p50: percentile(rss, 50), p95: percentile(rss, 95), last: rss.at(-1) },
    externalToolCalls: 0,
  };
}

const results = {
  schemaVersion: 1,
  generatedAt: process.env.SOURCE_DATE_EPOCH ? new Date(Number(process.env.SOURCE_DATE_EPOCH) * 1000).toISOString() : new Date().toISOString(),
  node: process.version,
  platform: process.platform,
  architecture: process.arch,
  methodology: 'First inspection is cold; remaining five inspections are warm in the same Node process. External tool calls are zero because core inspection uses only Node built-ins.',
  artifacts: {
    small: { path: 'valid.deb', ...await measure(path.join(root, 'valid.deb')) },
    large: { path: 'large-synthetic.zip', ...await measure(largePath) },
  },
  limitations: ['Cold measurement is process-local, not a fresh operating-system process cold start.', 'Synthetic stored ZIP is used for the large artifact; no performance claim is made for other platforms.'],
};
await fs.writeFile(path.join(repository, 'scripts', 'benchmark-results.json'), JSON.stringify(results, null, 2) + '\n');
console.log(JSON.stringify(results, null, 2));
await fs.rm(root, { recursive: true, force: true });
