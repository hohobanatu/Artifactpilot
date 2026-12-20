import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectArtifact } from '../dist/index.js';
import { generateFixtures } from '../fixtures/generate.mjs';

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const root = await fs.mkdtemp(path.join(os.tmpdir(), 'artifactpilot-fuzz-'));
await generateFixtures(root);
const names = ['valid.deb', 'valid.apk', 'binary-manifest.apk', 'valid.exe', 'valid.AppImage', 'valid.zip', 'zip64.zip'];
let state = 0x12345678;
const random = () => {
  state ^= state << 13;
  state ^= state >>> 17;
  state ^= state << 5;
  return state >>> 0;
};
const unexpected = [];
const expected = [];
const iterations = 500;
for (let iteration = 0; iteration < iterations; iteration += 1) {
  const name = names[random() % names.length];
  const original = await fs.readFile(path.join(root, name));
  let data = Buffer.from(original);
  const mutations = 1 + random() % 8;
  for (let mutation = 0; mutation < mutations; mutation += 1) {
    const operation = random() % 4;
    if (operation === 0 && data.length > 0) data[random() % data.length] = random() & 0xff;
    else if (operation === 1 && data.length > 0) data[random() % data.length] = 0;
    else if (operation === 2) data[random() % (data.length + 1)] = random() & 0xff;
    else if (data.length > 1) data[random() % data.length] = 0xff;
  }
  if (random() % 5 === 0) data = data.subarray(0, random() % (data.length + 1));
  const candidate = path.join(root, `mutant-${iteration}`);
  await fs.writeFile(candidate, data);
  try {
    await inspectArtifact(candidate);
    expected.push({ iteration, name, outcome: 'completed' });
  } catch (error) {
    if (error && error.name === 'ArtifactPilotError') expected.push({ iteration, name, outcome: error.code });
    else unexpected.push({ iteration, name, error: String(error), stack: error?.stack?.split('\n').slice(0, 3) });
  }
}
const results = {
  schemaVersion: 1,
  generatedAt: process.env.SOURCE_DATE_EPOCH ? new Date(Number(process.env.SOURCE_DATE_EPOCH) * 1000).toISOString() : new Date().toISOString(),
  seed: '0x12345678',
  iterations,
  expectedOutcomes: expected.length,
  unexpectedErrors: unexpected.length,
  unexpected,
  node: process.version,
  platform: process.platform,
};
await fs.writeFile(path.join(repository, 'scripts', 'fuzz-results.json'), JSON.stringify(results, null, 2) + '\n');
console.log(JSON.stringify(results, null, 2));
await fs.rm(root, { recursive: true, force: true });
if (unexpected.length > 0) process.exitCode = 1;
