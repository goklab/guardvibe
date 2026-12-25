import { existsSync, statSync } from "fs";
import { dirname, resolve } from "path";

/**
 * Walk up from `start` to the nearest directory that looks like a project root
 * (`package.json` or `.git`). Falls back to the start directory (or its parent
 * when `start` is a file) so callers never write into nested route folders.
 */
export function findProjectRoot(start: string): string {
  let current = resolve(start);
  try {
    if (statSync(current).isFile()) current = dirname(current);
  } catch {
    // Path may not exist yet; still walk from the resolved location.
  }

  const fallback = current;
  while (true) {
    if (existsSync(resolve(current, "package.json")) || existsSync(resolve(current, ".git"))) {
      return current;
    }
    const parent = dirname(current);
    if (parent === current) return fallback;
    current = parent;
  }
}
