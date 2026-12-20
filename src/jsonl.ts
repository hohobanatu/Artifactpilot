import { errorReport } from './errors.js';

export interface JsonlRequest {
  id: string;
  command: string;
  args?: Record<string, unknown>;
  timeoutMs?: number;
}

export interface JsonlHandlerResult {
  result: unknown;
  exitCode: number;
}

export interface JsonlLimits {
  maxQueue?: number;
  concurrency?: number;
  timeoutMs?: number;
  maxIds?: number;
}

interface QueueItem {
  request: JsonlRequest;
  controller: AbortController;
}

function writeError(write: (value: unknown) => void, id: string, error: unknown, exitCode = 3): void {
  const reported = errorReport(error);
  write({ id, ok: false, error: reported, exitCode });
}

export async function runJsonl(
  lines: AsyncIterable<string>,
  handler: (request: JsonlRequest, signal: AbortSignal) => Promise<JsonlHandlerResult>,
  write: (value: unknown) => void,
  limits: JsonlLimits = {},
): Promise<void> {
  const maxQueue = limits.maxQueue ?? 16;
  const concurrency = limits.concurrency ?? 2;
  const defaultTimeout = limits.timeoutMs ?? 5000;
  const maxIds = limits.maxIds ?? 4096;
  if (maxQueue < 1 || concurrency < 1 || defaultTimeout < 1 || maxIds < 1) throw new Error('Invalid JSONL limits');
  const queue: QueueItem[] = [];
  const pending = new Map<string, AbortController>();
  const seen = new Set<string>();
  let active = 0;
  const workers = new Set<Promise<void>>();

  const pump = (): void => {
    while (active < concurrency && queue.length > 0) {
      const item = queue.shift();
      if (!item) break;
      const { request, controller } = item;
      active += 1;
      const worker = (async () => {
        const timeout = setTimeout(() => controller.abort('timeout'), request.timeoutMs ?? defaultTimeout);
        try {
          if (controller.signal.aborted) throw { code: controller.signal.reason === 'cancelled' ? 'cancelled' : 'timeout', message: 'Request timed out or cancelled' };
          const result = await Promise.race([
            handler(request, controller.signal),
            new Promise<never>((_, reject) => {
              controller.signal.addEventListener('abort', () => reject({ code: controller.signal.reason === 'cancelled' ? 'cancelled' : 'timeout', message: 'Request timed out or cancelled' }), { once: true });
            }),
          ]);
          if (controller.signal.aborted) {
            writeError(write, request.id, { code: controller.signal.reason === 'cancelled' ? 'cancelled' : 'timeout', message: 'Request timed out or cancelled' }, 2);
          } else {
            write({ id: request.id, ok: true, result: result.result, exitCode: result.exitCode });
          }
        } catch (error) {
          const reported = errorReport(error);
          write({ id: request.id, ok: false, error: reported, exitCode: reported.code === 'timeout' || reported.code === 'cancelled' ? 2 : 3 });
        } finally {
          clearTimeout(timeout);
          pending.delete(request.id);
          active -= 1;
          pump();
        }
      })();
      workers.add(worker);
      void worker.finally(() => workers.delete(worker));
    }
  };

  for await (const line of lines) {
    if (line.trim().length === 0) continue;
    let request: JsonlRequest;
    try {
      const parsed = JSON.parse(line) as Partial<JsonlRequest>;
      if (typeof parsed.id !== 'string' || parsed.id.length === 0 || typeof parsed.command !== 'string' || parsed.command.length === 0) throw { code: 'bad_request', message: 'Invalid request' };
      if (parsed.timeoutMs !== undefined && (!Number.isSafeInteger(parsed.timeoutMs) || parsed.timeoutMs < 1)) throw { code: 'bad_request', message: 'Invalid timeout' };
      request = { id: parsed.id, command: parsed.command, ...(parsed.args ? { args: parsed.args } : {}), ...(parsed.timeoutMs !== undefined ? { timeoutMs: parsed.timeoutMs } : {}) };
    } catch (error) {
      writeError(write, 'unknown', error);
      continue;
    }
    if (seen.has(request.id)) {
      writeError(write, request.id, { code: 'duplicate_request_id', message: 'Request id must be unique' });
      continue;
    }
    if (seen.size >= maxIds) {
      writeError(write, request.id, { code: 'id_limit', message: 'JSONL request id limit reached' }, 2);
      continue;
    }
    seen.add(request.id);
    if (request.command === 'cancel') {
      const target = typeof request.args?.targetId === 'string' ? request.args.targetId : '';
      const controller = pending.get(target);
      if (!controller) {
        writeError(write, request.id, { code: 'unknown_request', message: 'Cancellation target is not active' }, 2);
      } else {
        controller.abort('cancelled');
        write({ id: request.id, ok: true, result: { cancelled: target }, exitCode: 0 });
      }
      continue;
    }
    if (pending.size + queue.length >= maxQueue) {
      writeError(write, request.id, { code: 'queue_full', message: 'JSONL request queue is full' }, 2);
      continue;
    }
    const controller = new AbortController();
    pending.set(request.id, controller);
    queue.push({ request, controller });
    pump();
  }
  while (pending.size > 0 || queue.length > 0) {
    pump();
    if (workers.size > 0) await Promise.race([...workers]);
    else if (queue.length > 0) pump();
  }
}
