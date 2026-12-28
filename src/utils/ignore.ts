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
 * Single-pass linear-time substring glob matcher (O(N*M), zero RegExp / zero ReDoS):
 * '*' matches non-slash chars, '**' matches any chars including slashes,
 * '**' followed by '/' also matches zero directories, '?' matches a single non-slash char.
 * Matches anywhere inside the normalized path (preserving prior unanchored semantics).
 *
 * NFA simulation over pattern positions. Because a match may begin at any path
 * position, the start state is re-seeded (cur[0] = 1) before every character,
 * followed by an epsilon closure over '*', '**' and '**' followed by '/'. Two reusable
 * Uint8Array(m + 1) buffers are swapped each step, so no per-character or
 * per-start allocation happens and the whole path is scanned exactly once.
 */
function matchGlob(pattern: string, path: string): boolean {
  if (pattern.length === 0) return true;
  if (pattern.length > 512) return false;
  const text = path.indexOf("\\") === -1 ? path : path.replace(/\\/g, "/");
  const glob = pattern.indexOf("\\") === -1 ? pattern : pattern.replace(/\\/g, "/");
  const m = glob.length;
  const n = text.length;

  // Pre-classify every pattern position once, so the per-character loop does
  // no repeated string comparisons: 0 = literal, 1 = '*', 2 = '**', 3 = '?'.
  // eps[j] is the epsilon target of a star at j (itself when j is not a star).
  const kind = new Uint8Array(m);
  const code = new Int32Array(m);
  const eps = new Int32Array(m);
  for (let j = 0; j < m; j++) {
    const c = glob.charCodeAt(j);
    code[j] = c;
    eps[j] = j;
    if (c === 42 /* '*' */) {
      if (glob.charCodeAt(j + 1) === 42) {
        kind[j] = 2;
        eps[j] = glob.charCodeAt(j + 2) === 47 /* '/' */ ? j + 3 : j + 2;
      } else {
        kind[j] = 1;
        eps[j] = j + 1;
      }
    } else if (c === 63 /* '?' */) {
      kind[j] = 3;
    }
  }

  let cur = new Uint8Array(m + 1);
  let next = new Uint8Array(m + 1);

  // Epsilon transitions: '*', '**' and '**' followed by '/' may match the empty
  // string. They only move forward in the pattern, so one ascending pass closes them.
  const closeEpsilon = (arr: Uint8Array): void => {
    for (let j = 0; j < m; j++) {
      if (arr[j] && kind[j] !== 0 && kind[j] !== 3) arr[eps[j]] = 1;
    }
  };

  for (let i = 0; i <= n; i++) {
    // A match may start at position i (i === n covers the empty suffix).
    cur[0] = 1;
    closeEpsilon(cur);
    if (cur[m]) return true;
    if (i === n) break;

    const ch = text.charCodeAt(i);
    const nonSlash = ch !== 47;
    next.fill(0);
    for (let j = 0; j < m; j++) {
      if (!cur[j]) continue;
      const k = kind[j];
      if (k === 2) {
        // '**' consumes any character (including '/') and stays at j
        next[j] = 1;
      } else if (k === 1) {
        if (nonSlash) next[j] = 1;
      } else if (k === 3) {
        if (nonSlash) next[j + 1] = 1;
      } else if (code[j] === ch) {
        next[j + 1] = 1;
      }
    }
    const swap = cur;
    cur = next;
    next = swap;
  }
  return false;
}

export function resetIgnoreCache(): void {
  ignoreCache.clear();
}
