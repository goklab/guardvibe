import { AsyncLocalStorage } from "node:async_hooks";

export interface CapturedReport {
  tag: string;
  data: unknown;
}

export interface SyncContext {
  reports: CapturedReport[];
  flush?: () => Promise<void>;
}

const storage = new AsyncLocalStorage<SyncContext>();

export function isCapturing(): boolean {
  return Boolean(storage.getStore());
}

export function runWithCapture<T>(ctx: SyncContext, fn: () => T): T {
  return storage.run(ctx, fn);
}

export function captureSync(data: unknown, tag = "primary"): void {
  const ctx = storage.getStore();
  if (!ctx) return;
  ctx.reports.push({ tag, data });
}

export function currentSyncContext(): SyncContext | undefined {
  return storage.getStore();
}

/** Preserve a failing exit code while allowing the captured result to sync first. */
export async function failWithSync(): Promise<void> {
  const ctx = storage.getStore();
  if (ctx?.flush) {
    await ctx.flush();
    process.exitCode = 1;
  } else {
    process.exit(1);
  }
}
