import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { inspectArtifact } from '../dist/index.js';
import { zip } from '../fixtures/generate.mjs';
import { fixtures, runCli } from './helpers.mjs';

test('inspection deadline stops large archive processing', async (t) => {
  const root = await fixtures(t);
  const candidate = path.join(root, 'large-timeout.zip');
  await fs.writeFile(candidate, zip([{ name: 'large.bin', data: Buffer.alloc(8 * 1024 * 1024, 1), method: 0 }]));
  await assert.rejects(inspectArtifact({ path: candidate, timeoutMs: 1 }), (error) => error.code === 'timeout');
  const cli = await runCli(['inspect', candidate, '--timeout-ms', '1']);
  assert.equal(cli.code, 2);
  assert.equal(JSON.parse(cli.stdout).error.code, 'timeout');
});

test('normal inspection remains within the default deadline', async (t) => {
  const root = await fixtures(t);
  const report = await inspectArtifact(path.join(root, 'valid.deb'));
  assert.equal(report.subject.kind, 'deb');
});
