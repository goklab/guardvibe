// .guardvibeignore file support.
//
// Format (one entry per line):
//   VG012                           — ignore VG012 in all files
//   VG420:src/app/api/webhook/*     — ignore VG420 in webhook routes
//   VG956:**/admin/**               — ignore VG956 in admin paths
//   # comment lines
//
// Supports simple glob matching: * matches any segment, ** matches any depth.

import { readFileSync } from "fs";
import { join } from "path";

export interface IgnoreEntry {
  ruleId: string;
  filePattern: string | null; // null = all files
}

const ignoreCache: Map<string, IgnoreEntry[]> = new Map();

export function loadIgnoreFile(dir: string): IgnoreEntry[] {
  const cached = ignoreCache.get(dir);
  if (cached) return cached;

  const ignorePath = join(dir, ".guardvibeignore");
  const entries: IgnoreEntry[] = [];

  try {
    const content = readFileSync(ignorePath, "utf-8");
    const lines = content.split("\n");

    for (const raw of lines) {
      const line = raw.trim();
      if (!line || line.startsWith("#")) continue;

      const colonIdx = line.indexOf(":");
      if (colonIdx > 0 && line.startsWith("VG")) {
        const ruleId = line.substring(0, colonIdx);
        const filePattern = line.substring(colonIdx + 1).trim();
        entries.push({ ruleId, filePattern: filePattern || null });
      } else if (line.startsWith("VG")) {
        entries.push({ ruleId: line, filePattern: null });
      }
    }
  } catch {
    // No .guardvibeignore file — that's fine
  }

  ignoreCache.set(dir, entries);
  return entries;
}

/**
 * Check if a rule should be ignored for a given file path.
 */
export function isIgnored(entries: IgnoreEntry[], ruleId: string, filePath?: string): boolean {
  for (const entry of entries) {
    if (entry.ruleId !== ruleId) continue;

    // No file pattern = ignore everywhere
    if (!entry.filePattern) return true;

    // Match file pattern
    if (filePath && matchGlob(entry.filePattern, filePath)) return true;
  }
  return false;
}

/**
 * Linear-time substring glob matcher (O(N*M), zero RegExp / zero ReDoS):
 * '*' matches non-slash chars, '**' matches any chars including slashes,
 * '?' matches a single non-slash char. Matches anywhere inside the normalized path
 * (preserving prior unanchored semantics).
 */
function matchGlobAt(pattern: string, path: string, startPos: number): boolean {
  const m = pattern.length;
  const n = path.length;
  // DP over pattern index: reachable[j] = pattern[0..j) matches path[startPos..i)
  let dp = new Uint8Array(m + 1);
  dp[0] = 1;
  // Advance epsilon transitions (* / ** / **/)
  const closeEpsilon = (arr: Uint8Array): void => {
    for (let j = 0; j < m; j++) {
      if (!arr[j]) continue;
      if (pattern[j] === "*" && pattern[j + 1] === "*") {
        const next = pattern[j + 2] === "/" ? j + 3 : j + 2;
        arr[next] = 1;
      } else if (pattern[j] === "*") {
        arr[j + 1] = 1;
      }
    }
  };
  closeEpsilon(dp);
  if (dp[m]) return true;

  for (let i = startPos; i < n; i++) {
    const ch = path[i];
    const next = new Uint8Array(m + 1);
    for (let j = 0; j < m; j++) {
      if (!dp[j]) continue;
      if (pattern[j] === "*" && pattern[j + 1] === "*") {
        // '**' consumes any character (including '/') and stays at j
        next[j] = 1;
      } else if (pattern[j] === "*") {
        if (ch !== "/") next[j] = 1;
      } else if (pattern[j] === "?") {
        if (ch !== "/") next[j + 1] = 1;
      } else if (pattern[j] === ch) {
        next[j + 1] = 1;
      }
    }
    closeEpsilon(next);
    if (next[m]) return true;
    dp = next;
  }
  return false;
}

function matchGlob(pattern: string, path: string): boolean {
  if (pattern.length === 0) return true;
  if (pattern.length > 512) return false;
  const normalizedPath = path.replace(/\\/g, "/");
  const normalizedPattern = pattern.replace(/\\/g, "/");
  for (let start = 0; start <= normalizedPath.length; start++) {
    if (matchGlobAt(normalizedPattern, normalizedPath, start)) return true;
  }
  return false;
}

export function resetIgnoreCache(): void {
  ignoreCache.clear();
}
