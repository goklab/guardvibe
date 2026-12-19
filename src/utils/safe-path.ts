/**
 * Path-boundary helpers for MCP file tools and directory walkers.
 *
 * MCP clients (and prompt-injected agents) can pass arbitrary filesystem paths.
 * These helpers keep reads inside the process working directory and any MCP
 * roots the client advertises, and they refuse to follow symlinks out of that
 * sandbox.
 */

import { existsSync, lstatSync, realpathSync } from "fs";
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
  try {
    return realpathSync(target);
  } catch {
    const parent = dirname(target);
    if (parent === target) return resolve(target);
    try {
      return resolve(realpathSync(parent), target.slice(parent.length + 1));
    } catch {
      return resolve(target);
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
  const real = existsSync(resolved) ? realpathOrResolve(resolved) : realpathOrResolve(resolved);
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

/**
 * Like `resolveSafePath`, but also require a regular file. Symlinks are
 * rejected so a repository cannot redirect a read outside the sandbox.
 */
export function resolveSafeRegularFile(inputPath: string, roots: string[] = allowedRoots): SafePathResult {
  const result = resolveSafePath(inputPath, roots);
  if (!result.ok || !result.path) return result;
  const stat = lstatOrNull(result.path);
  if (!stat || stat.isSymbolicLink() || !stat.isFile()) {
    return { ok: false, error: "Path is not a readable file inside the allowed project roots." };
  }
  return result;
}

export function mcpPathError(inputPath: string): string | null {
  const result = resolveSafePath(inputPath);
  return result.ok ? null : (result.error ?? "Path is outside the allowed project roots.");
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
