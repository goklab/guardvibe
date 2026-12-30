/**
 * Path-boundary helpers for MCP file tools and directory walkers.
 *
 * MCP clients (and prompt-injected agents) can pass arbitrary filesystem paths.
 * These helpers keep reads inside the process working directory and any MCP
 * roots the client advertises, and they refuse to follow symlinks out of that
 * sandbox.
 */

import { lstatSync, realpathSync } from "fs";
import { homedir } from "os";
import { dirname, isAbsolute, relative, resolve, sep } from "path";
import { fileURLToPath } from "url";

let allowedRoots: string[] = [resolve(process.cwd())];

export function setAllowedRoots(roots: string[]): void {
  const normalized = roots
    .map((root) => {
      try {
        return realpathSync(root);
      } catch {
        return resolve(root);
      }
    })
    .filter(Boolean);
  allowedRoots = normalized.length > 0 ? [...new Set(normalized)] : [resolve(process.cwd())];
}

export function resetAllowedRoots(): void {
  allowedRoots = [resolve(process.cwd())];
}

export function getAllowedRoots(): string[] {
  return [...allowedRoots];
}

export function rootsFromFileUris(uris: string[]): string[] {
  const roots: string[] = [];
  for (const uri of uris) {
    try {
      if (uri.startsWith("file:")) {
        roots.push(fileURLToPath(uri));
      } else if (isAbsolute(uri)) {
        roots.push(uri);
      }
    } catch {
      // Ignore malformed root URIs from the client.
    }
  }
  return roots;
}

export function isPathInside(child: string, parent: string): boolean {
  const rel = relative(parent, child);
  return rel === "" || (!rel.startsWith(`..${sep}`) && rel !== ".." && !isAbsolute(rel));
}

function realpathOrResolve(target: string): string {
  const abs = resolve(target);
  try {
    return realpathSync(abs);
  } catch {
    // Walk up ancestors until an existing path is found so multi-level
    // non-existent paths under a symlink cannot bypass root containment.
    const pending: string[] = [];
    let cur = abs;
    while (true) {
      const parent = dirname(cur);
      if (parent === cur) return abs;
      const base = cur.slice(parent.length).replace(/^[/\\]+/, "");
      if (base) pending.unshift(base);
      cur = parent;
      try {
        return resolve(realpathSync(cur), ...pending);
      } catch {
        // Keep walking up until an existing ancestor is reached.
      }
    }
  }
}

export interface SafePathResult {
  ok: boolean;
  path?: string;
  error?: string;
}

/**
 * Resolve `inputPath` and require the real path to sit inside one of the
 * allowed roots. Error messages never echo the resolved absolute path.
 */
export function resolveSafePath(inputPath: string, roots: string[] = allowedRoots): SafePathResult {
  if (typeof inputPath !== "string" || inputPath.trim() === "") {
    return { ok: false, error: "Path is required." };
  }
  if (inputPath.includes("\0")) {
    return { ok: false, error: "Path contains invalid characters." };
  }

  const resolved = resolve(inputPath);
  const real = realpathOrResolve(resolved);
  const effectiveRoots = roots.length > 0 ? roots : [resolve(process.cwd())];

  const allowed = effectiveRoots.some((root) => {
    const realRoot = realpathOrResolve(root);
    return isPathInside(real, realRoot);
  });

  if (!allowed) {
    return { ok: false, error: "Path is outside the allowed project roots." };
  }

  return { ok: true, path: resolved };
}

export function mcpPathError(inputPath: string): string | null {
  const result = resolveSafePath(inputPath);
  return result.ok ? null : (result.error ?? "Path is outside the allowed project roots.");
}

/**
 * Resolve a repository-relative path (for example one listed by `git diff`)
 * and require its real location to stay inside `root`. Returns the canonical
 * path so the subsequent read does not follow a symlink that was swapped in
 * after the check. Escaping symlinks, `..` segments, absolute paths, drive
 * letters and null bytes are rejected.
 */
export function resolveContainedFile(root: string, relPath: string): SafePathResult {
  if (typeof relPath !== "string" || relPath === "") {
    return { ok: false, error: "Path is required." };
  }
  if (relPath.includes("\0") || root.includes("\0")) {
    return { ok: false, error: "Path contains invalid characters." };
  }
  // Backslash is a separator only on Windows; on POSIX it is a valid filename character.
  const normalized = process.platform === "win32" ? relPath.replace(/\\/g, "/") : relPath;
  if (isAbsolute(normalized) || /^[A-Za-z]:/.test(normalized)) {
    return { ok: false, error: "Path is outside the allowed project roots." };
  }
  const realRoot = realpathOrResolve(root);
  let real: string;
  try {
    real = realpathSync(resolve(realRoot, normalized));
  } catch {
    return { ok: false, error: "File not found." };
  }
  if (!isPathInside(real, realRoot)) {
    return { ok: false, error: "Path is outside the allowed project roots." };
  }
  return { ok: true, path: real };
}

export function constrainMcpPath(inputPath: string): string {
  const result = resolveSafePath(inputPath);
  if (!result.ok || !result.path) {
    throw new Error(result.error ?? "Path is outside the allowed project roots.");
  }
  return result.path;
}

/** True when `candidate` is the home directory or a sensitive credential file. */
export function isSensitiveHomePath(candidate: string): boolean {
  const home = resolve(homedir());
  const real = realpathOrResolve(candidate);
  if (!isPathInside(real, home) && real !== home) return false;
  const rel = relative(home, real).replace(/\\/g, "/");
  if (rel === "" || rel === ".") return true;
  return /^(?:\.ssh|\.gnupg|\.aws|\.config\/gh|\.npmrc|\.netrc|\.docker\/config\.json)(?:\/|$)/.test(rel);
}

export function lstatOrNull(target: string): ReturnType<typeof lstatSync> | null {
  try {
    return lstatSync(target);
  } catch {
    return null;
  }
}
