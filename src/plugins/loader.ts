import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from "fs";
import { join, resolve, isAbsolute, relative, sep } from "path";
import { pathToFileURL } from "url";
import type { SecurityRule } from "../data/rules/types.js";
import type { GuardVibePlugin, GuardVibeTool } from "./types.js";
import { BUILTIN_TOOL_NAME_SET } from "../server/builtin-tools.js";

interface ValidationResult {
  valid: boolean;
  rules: SecurityRule[];
  tools: GuardVibeTool[];
  errors: string[];
}

const PACKAGE_NAME = /^(?:@[a-zA-Z0-9._-]+\/)?[a-zA-Z0-9._-]+$/;

function isValidRule(rule: any): rule is SecurityRule {
  return (
    rule &&
    typeof rule === "object" &&
    typeof rule.id === "string" &&
    typeof rule.name === "string" &&
    typeof rule.severity === "string" &&
    typeof rule.description === "string" &&
    rule.pattern instanceof RegExp &&
    rule.pattern.global === true &&
    Array.isArray(rule.languages) &&
    typeof rule.fix === "string"
  );
}

export function validatePlugin(raw: any): ValidationResult {
  const errors: string[] = [];

  if (!raw || typeof raw !== "object") {
    return { valid: false, rules: [], tools: [], errors: ["Plugin is not an object"] };
  }

  if (typeof raw.name !== "string" || !raw.name) {
    return { valid: false, rules: [], tools: [], errors: ["Plugin missing 'name'"] };
  }

  if (typeof raw.version !== "string" || !raw.version) {
    return { valid: false, rules: [], tools: [], errors: ["Plugin missing 'version'"] };
  }

  const rules: SecurityRule[] = [];
  if (Array.isArray(raw.rules)) {
    for (const rule of raw.rules) {
      if (isValidRule(rule)) {
        rules.push(rule);
      } else {
        errors.push(`Invalid rule skipped: ${rule?.id ?? "unknown"}`);
      }
    }
  }

  const tools: GuardVibeTool[] = [];
  if (Array.isArray(raw.tools)) {
    for (const tool of raw.tools) {
      if (tool && typeof tool.name === "string" && typeof tool.handler === "function") {
        if (BUILTIN_TOOL_NAME_SET.has(tool.name)) {
          errors.push(`Tool name collides with a built-in tool: ${tool.name}`);
          continue;
        }
        tools.push(tool);
      } else {
        errors.push(`Invalid tool skipped: ${tool?.name ?? "unknown"}`);
      }
    }
  }

  return { valid: true, rules, tools, errors };
}

const PLUGIN_PATTERNS = [
  /^guardvibe-rules-/,
  /^@guardvibe\/rules-/,
  /^@guardvibe-pro\/rules-/,
];

export function pluginsEnabled(): boolean {
  return process.env.GUARDVIBE_ALLOW_PLUGINS === "1";
}

function isInside(child: string, parent: string): boolean {
  const rel = relative(parent, child);
  return rel === "" || (!rel.startsWith(`..${sep}`) && rel !== ".." && !isAbsolute(rel));
}

function realpathIfExists(target: string): string | null {
  try {
    return realpathSync(target);
  } catch {
    return null;
  }
}

function findPluginPackages(nodeModulesDir: string): string[] {
  const found: string[] = [];

  let entries: string[];
  try {
    entries = readdirSync(nodeModulesDir);
  } catch {
    return found;
  }

  for (const entry of entries) {
    if (PLUGIN_PATTERNS[0].test(entry)) {
      found.push(entry);
      continue;
    }

    if (entry === "@guardvibe" || entry === "@guardvibe-pro") {
      try {
        const scopedEntries = readdirSync(join(nodeModulesDir, entry));
        for (const scoped of scopedEntries) {
          if (scoped.startsWith("rules-")) {
            found.push(`${entry}/${scoped}`);
          }
        }
      } catch {}
    }
  }

  return found;
}

function resolveSafePluginPath(specifier: string, baseDir: string): string | null {
  const projectRoot = realpathIfExists(baseDir) ?? resolve(baseDir);
  const nodeModulesRoot = realpathIfExists(join(baseDir, "node_modules")) ?? resolve(baseDir, "node_modules");

  if (specifier.includes("\0") || specifier.includes("..")) {
    return null;
  }

  let candidate: string;
  if (specifier.startsWith(".") || isAbsolute(specifier)) {
    candidate = resolve(baseDir, specifier);
  } else {
    if (!PACKAGE_NAME.test(specifier) && !/^@[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+$/.test(specifier)) {
      return null;
    }
    candidate = join(baseDir, "node_modules", specifier);
  }

  if (!existsSync(candidate)) return null;

  let realCandidate: string;
  try {
    const stat = lstatSync(candidate);
    if (stat.isSymbolicLink()) {
      realCandidate = realpathSync(candidate);
    } else {
      realCandidate = realpathSync(candidate);
    }
  } catch {
    return null;
  }

  const insideProject = isInside(realCandidate, projectRoot);
  const insideNodeModules = isInside(realCandidate, nodeModulesRoot);
  if (!insideProject && !insideNodeModules) return null;

  return resolvePluginEntry(realCandidate, projectRoot, nodeModulesRoot);
}

function resolvePluginEntry(realPath: string, projectRoot: string, nodeModulesRoot: string): string | null {
  let entry = realPath;
  try {
    const stat = lstatSync(realPath);
    if (stat.isDirectory()) {
      let main = "index.js";
      const pkgPath = join(realPath, "package.json");
      if (existsSync(pkgPath)) {
        try {
          const pkg = JSON.parse(readFileSync(pkgPath, "utf-8")) as { main?: unknown };
          if (typeof pkg.main === "string" && pkg.main && !pkg.main.includes("..")) {
            main = pkg.main;
          }
        } catch {
          // Fall back to index.js when package.json cannot be parsed.
        }
      }
      entry = realpathSync(resolve(realPath, main));
    }
  } catch {
    return null;
  }

  if (!isInside(entry, projectRoot) && !isInside(entry, nodeModulesRoot)) return null;
  return entry;
}

async function loadPluginModule(specifier: string, baseDir: string): Promise<GuardVibePlugin | null> {
  try {
    const modulePath = resolveSafePluginPath(specifier, baseDir);
    if (!modulePath) {
      console.error(`[guardvibe] Refusing to load plugin "${specifier}": path is outside the project or invalid`);
      return null;
    }

    const mod = await import(pathToFileURL(modulePath).href);
    const plugin = mod.default ?? mod.plugin ?? mod;

    return plugin;
  } catch (err) {
    console.error(`[guardvibe] Failed to load plugin "${specifier}": ${err instanceof Error ? err.message : err}`);
    return null;
  }
}

export interface LoadedPlugins {
  rules: SecurityRule[];
  tools: GuardVibeTool[];
  loaded: string[];
  errors: string[];
}

async function ingestPlugin(
  specifier: string,
  baseDir: string,
  result: LoadedPlugins,
): Promise<void> {
  const raw = await loadPluginModule(specifier, baseDir);
  if (!raw) {
    result.errors.push(`Failed to load: ${specifier}`);
    return;
  }

  const validation = validatePlugin(raw);
  if (!validation.valid) {
    result.errors.push(`Invalid plugin ${specifier}: ${validation.errors.join(", ")}`);
    return;
  }

  result.rules.push(...validation.rules);
  result.tools.push(...validation.tools);
  result.loaded.push(specifier);
  if (validation.errors.length > 0) {
    result.errors.push(...validation.errors.map(e => `${specifier}: ${e}`));
  }
}

export async function discoverPlugins(baseDir: string, configPlugins: string[] = []): Promise<LoadedPlugins> {
  const result: LoadedPlugins = { rules: [], tools: [], loaded: [], errors: [] };

  if (!pluginsEnabled()) {
    if (configPlugins.length > 0) {
      result.errors.push("Plugin loading is disabled. Set GUARDVIBE_ALLOW_PLUGINS=1 to opt in.");
    }
    return result;
  }

  const seen = new Set<string>();

  // 1. Convention-based discovery (opt-in only)
  const nodeModulesDir = join(baseDir, "node_modules");
  const conventionPackages = findPluginPackages(nodeModulesDir);

  for (const pkgName of conventionPackages) {
    if (seen.has(pkgName)) continue;
    seen.add(pkgName);
    await ingestPlugin(pkgName, baseDir, result);
  }

  // 2. Config-based plugins (opt-in only; paths still validated)
  for (const specifier of configPlugins) {
    if (typeof specifier !== "string" || seen.has(specifier)) continue;
    seen.add(specifier);
    await ingestPlugin(specifier, baseDir, result);
  }

  return result;
}
