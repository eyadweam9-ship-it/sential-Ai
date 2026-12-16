import { AsyncLocalStorage } from 'async_hooks';

/**
 * Cancelling a scan. Each running scan owns one abort signal, and everything started inside that scan
 * (tool processes, gateway requests, auditor fetches, waits) finds the signal through the async context,
 * so no tool has to be handed it explicitly.
 */
export class ScanCancelledError extends Error {
  constructor() {
    super('The scan was cancelled.');
    this.name = 'ScanCancelledError';
  }
}

const context = new AsyncLocalStorage<AbortSignal | undefined>();
const running = new Map<number, AbortController>();

/** Runs a scan's work so that cancelRunningScan(scanId) can stop it. A scan can only run once at a time. */
export async function runCancellable<T>(scanId: number, work: () => Promise<T>): Promise<T> {
  if (running.has(scanId)) throw new Error(`Scan #${scanId} is already running.`);
  const controller = new AbortController();
  running.set(scanId, controller);
  try {
    return await context.run(controller.signal, work);
  } finally {
    running.delete(scanId);
  }
}

/** Stops a scan running in this process. Returns false when there is nothing to stop. */
export function cancelRunningScan(scanId: number): boolean {
  const controller = running.get(scanId);
  controller?.abort(new ScanCancelledError());
  return Boolean(controller);
}

export function isScanRunning(scanId: number): boolean {
  return running.has(scanId);
}

/** The signal of the scan this code is running in, if any. */
export function currentScanSignal(): AbortSignal | undefined {
  return context.getStore();
}

export function scanCancelled(): boolean {
  return Boolean(currentScanSignal()?.aborted);
}

export function throwIfCancelled(): void {
  if (scanCancelled()) throw new ScanCancelledError();
}

/** For clean-up that must still run after the scan was cancelled. */
export function ignoringCancellation<T>(work: () => T): T {
  return context.run(undefined, work);
}

/** Abort signal for one HTTP request: its own time limit, plus the scan being cancelled. */
export function requestSignal(timeoutMs: number): AbortSignal {
  const timeout = AbortSignal.timeout(timeoutMs);
  const scan = currentScanSignal();
  return scan ? AbortSignal.any([timeout, scan]) : timeout;
}

/** Waits, but ends at once with ScanCancelledError when the scan is cancelled. */
export function cancellableSleep(ms: number): Promise<void> {
  const signal = currentScanSignal();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new ScanCancelledError());
    const onAbort = () => { clearTimeout(timer); reject(new ScanCancelledError()); };
    const timer = setTimeout(() => { signal?.removeEventListener('abort', onAbort); resolve(); }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}
