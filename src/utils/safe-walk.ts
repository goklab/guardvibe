/**
 * Symlink-safe directory walking. Uses lstat and never descends into a
 * symlink, so a repository cannot redirect a scan outside its root.
 */

import { lstatSync, readdirSync, readFileSync } from "fs";
import { join, resolve } from "path";
import { isPathInside } from "./safe-path.js";

export interface WalkJsOptions {
  maxFiles?: number;
  maxFileSize?: number;
  skipDirs?: Set<string>;
  extensions?: RegExp;
}

const DEFAULT_SKIP = new Set([
  "node_modules", ".git", ".next", "build", "dist", ".turbo", "coverage",
]);

export function walkJsFiles(
  root: string,
  options: WalkJsOptions = {},
): Array<{ path: string; content: string }> {
  const files: Array<{ path: string; content: string }> = [];
  const maxFiles = options.maxFiles ?? 500;
  const maxFileSize = options.maxFileSize ?? 100_000;
  const skip = options.skipDirs ?? DEFAULT_SKIP;
  const extensions = options.extensions ?? /\.(ts|tsx|js|jsx|mts|cts)$/;
  const resolvedRoot = resolve(root);

  let rootStat;
  try {
    rootStat = lstatSync(resolvedRoot);
  } catch {
    return files;
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) return files;

  const MAX_DEPTH = 64;
  const walk = (dir: string, depth: number): void => {
    if (depth > MAX_DEPTH || files.length >= maxFiles) return;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }

    for (const entry of entries) {
      if (files.length >= maxFiles) return;
      if (skip.has(entry)) continue;

      const full = join(dir, entry);
      let stat;
      try {
        stat = lstatSync(full);
      } catch {
        continue;
      }

      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        if (!isPathInside(full, resolvedRoot)) continue;
        walk(full, depth + 1);
        continue;
      }
      if (!stat.isFile()) continue;
      if (!extensions.test(entry)) continue;
      if (stat.size > maxFileSize) continue;
      if (!isPathInside(full, resolvedRoot)) continue;

      try {
        const content = readFileSync(full, "utf-8");
        const relPath = full.startsWith(resolvedRoot + "/")
          ? full.slice(resolvedRoot.length + 1)
          : full.slice(resolvedRoot.length).replace(/^[/\\]/, "");
        files.push({ path: relPath, content });
      } catch {
        // Skip unreadable files.
      }
    }
  };

  walk(resolvedRoot, 0);
  return files;
}
