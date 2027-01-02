/**
 * Shared recursive directory walker used by scan-directory, export-sarif,
 * compliance-report, policy-check, and generate-policy tools.
 */

import { lstatSync, readdirSync } from "fs";
import { join, extname, resolve, relative, sep } from "path";
import { isPathInside } from "./safe-path.js";
import { EXTENSION_MAP, CONFIG_FILE_MAP, isExcludedFilename, isDotEnvFilename } from "./constants.js";

/**
 * Recursively walk a directory, collecting file paths that match
 * known source extensions, Dockerfiles, or config file names.
 *
 * @param dir       - Directory to walk
 * @param recursive - Whether to descend into subdirectories
 * @param excludes  - Set of directory names to skip
 * @param results   - Accumulator array (mutated in place)
 * @param unsupportedResults - Optional accumulator for files with unsupported types
 */
const MAX_WALK_DEPTH = 64;
const MAX_WALK_FILES = 50_000;

export function walkDirectory(
  dir: string,
  recursive: boolean,
  excludes: Set<string>,
  results: string[],
  unsupportedResults?: string[],
  depth = 0,
  originalRoot?: string
): void {
  if (depth > MAX_WALK_DEPTH || results.length >= MAX_WALK_FILES) return;
  const walkRoot = resolve(dir);
  try {
    const rootStat = lstatSync(walkRoot);
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) return;
  } catch {
    return;
  }

  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    if (excludes.has(entry.name)) continue;
    const fullPath = join(dir, entry.name);
    const top = originalRoot ?? walkRoot;
    let hasPathExcludes = false;
    for (const pattern of excludes) {
      if (pattern.includes("/")) { hasPathExcludes = true; break; }
    }
    if (hasPathExcludes && excludes.has(relative(top, fullPath).split(sep).join("/"))) continue;

    let stat;
    try {
      stat = lstatSync(fullPath);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink()) continue;
    if (!isPathInside(resolve(fullPath), walkRoot) && resolve(fullPath) !== walkRoot) continue;

    if (results.length >= MAX_WALK_FILES) return;
    if (stat.isDirectory() && recursive) {
      walkDirectory(fullPath, recursive, excludes, results, unsupportedResults, depth + 1, top);
    } else if (stat.isFile()) {
      if (isExcludedFilename(entry.name)) continue;
      const ext = extname(entry.name).toLowerCase();
      let matched = false;
      if (EXTENSION_MAP[ext]) {
        results.push(fullPath);
        matched = true;
      }
      if (entry.name.startsWith("Dockerfile") || entry.name.endsWith(".dockerfile")) {
        if (!results.includes(fullPath)) results.push(fullPath);
        matched = true;
      }
      if (CONFIG_FILE_MAP[entry.name] && !results.includes(fullPath)) {
        results.push(fullPath);
        matched = true;
      }
      if (isDotEnvFilename(entry.name) && !results.includes(fullPath)) {
        results.push(fullPath);
        matched = true;
      }
      if (!matched && unsupportedResults) {
        unsupportedResults.push(fullPath);
      }
    }
  }
}
