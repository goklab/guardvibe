/**
 * CLI: guardvibe auth-coverage [path]
 * Analyze authentication coverage across Next.js App Router routes.
 */

import { writeFileSync, existsSync, mkdirSync } from "fs";
import { resolve, dirname } from "path";
import { parseArgs, validateFormat, getOutputPath } from "./args.js";
import { analyzeAuthCoverage, findMiddlewareFile, formatAuthCoverage } from "../tools/auth-coverage.js";
import type { FileEntry } from "../tools/auth-coverage.js";
import { loadConfig } from "../utils/config.js";
import { walkJsFiles } from "../utils/safe-walk.js";

export async function runAuthCoverage(args: string[]): Promise<void> {
  const { flags, positional } = parseArgs(args);
  const targetPath = resolve(positional[0] ?? ".");
  const format = validateFormat(flags);
  const outputFile = getOutputPath(flags);

  const skip = new Set(["node_modules", ".git", ".next", "build", "dist", ".turbo", "coverage"]);
  const jsFiles: FileEntry[] = walkJsFiles(targetPath, { maxFiles: 500, skipDirs: skip });

  const routeFiles = jsFiles.filter(f => /\/(route|page)\.(ts|tsx|js|jsx)$/.test(f.path));
  const layoutFiles = jsFiles.filter(f => /\/layout\.(ts|tsx|js|jsx)$/.test(f.path));
  const middlewareFile = findMiddlewareFile(jsFiles);

  const config = loadConfig(targetPath);
  const report = analyzeAuthCoverage(routeFiles, middlewareFile?.content ?? "", layoutFiles, config.authExceptions, config.authFunctions);
  const formatArg = format === "json" ? "json" as const : "markdown" as const;
  const result = formatAuthCoverage(report, formatArg);

  if (outputFile) {
    const dir = dirname(outputFile);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }
    writeFileSync(outputFile, result, "utf-8");
    console.log(`  [OK] Results written to ${outputFile}`);
  } else {
    console.log(result);
  }
}
