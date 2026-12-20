import test from 'node:test';
import assert from 'node:assert/strict';
import { runJsonl } from '../dist/jsonl.js';

function lines(...values) {
  return (async function* () {
    for (const value of values) yield JSON.stringify(value);
  })();
}

function waitingHandler(request, signal) {
  return new Promise((resolve, reject) => {
    signal.addEventListener('abort', () => reject({ code: signal.reason === 'cancelled' ? 'cancelled' : 'timeout', message: 'stopped' }), { once: true });
  });
}

test('JSONL timeout rejects the request and frees the queue', async () => {
  const output = [];
  await runJsonl(lines({ id: 'slow', command: 'wait', timeoutMs: 10 }), waitingHandler, (value) => output.push(value), { concurrency: 1, maxQueue: 1 });
  assert.equal(output.length, 1);
  assert.equal(output[0].ok, false);
  assert.equal(output[0].error.code, 'timeout');
});

test('JSONL cancellation aborts the active request', async () => {
  const output = [];
  await runJsonl(lines(
    { id: 'slow', command: 'wait', timeoutMs: 1000 },
    { id: 'cancel', command: 'cancel', args: { targetId: 'slow' } },
  ), waitingHandler, (value) => output.push(value), { concurrency: 1, maxQueue: 2 });
  assert.ok(output.some((value) => value.id === 'cancel' && value.ok));
  assert.ok(output.some((value) => value.id === 'slow' && !value.ok && value.error.code === 'cancelled'));
});

test('JSONL bounded queue rejects excess work', async () => {
  const output = [];
  await runJsonl(lines(
    { id: 'one', command: 'wait', timeoutMs: 20 },
    { id: 'two', command: 'wait', timeoutMs: 20 },
  ), waitingHandler, (value) => output.push(value), { concurrency: 1, maxQueue: 1 });
  assert.ok(output.some((value) => value.id === 'two' && !value.ok && value.error.code === 'queue_full'));
});
