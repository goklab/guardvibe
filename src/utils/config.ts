import { execFileSync } from "child_process";
import { existsSync, readFileSync } from "fs";
import { homedir } from "os";
import { join, resolve, dirname } from "path";

export interface PolicyException {
  ruleId: string;
  reason: string;
  approvedBy?: string;
  expiresAt?: string;  // ISO date — exception expires after this date
  files?: string[];    // only apply to these files (glob patterns)
}

export interface CompliancePolicy {
  frameworks: string[];           // ["SOC2", "GDPR", "ISO27001"]
  failOn: "critical" | "high" | "medium" | "low";
  exceptions: PolicyException[];
  requiredControls?: string[];    // controls that MUST pass, e.g. ["SOC2:CC6.1"]
}

export interface GuardVibeConfig {
  rules: {
    disable: string[];
    severity: Record<string, string>;
  };
  scan: {
    exclude: string[];
    maxFileSize: number;
  };
  plugins: string[];
  compliance?: CompliancePolicy;
  /** Custom auth function names that GuardVibe should recognize as auth guards.
   *  e.g. ["requireAdmin", "verifyUser", "ensureLoggedIn"]
   *  These are added ON TOP of the built-in pattern-agnostic detection. */
  authFunctions?: string[];
  /** Routes that are intentionally public (no auth required).
   *  e.g. [{"path": "/blog", "reason": "Public page"}]
   *  These are excluded from auth-coverage unprotected count. */
  authExceptions?: Array<{ path: string; reason: string }>;
  /** Score calculation tweaks. Default density model is "linear" (matches
   *  pre-v3.0.50 behavior). Set to "exponential" for smoother decay past
   *  density 5 — projects with many medium findings will see slightly higher
   *  scores under exponential, projects with concentrated criticals will see
   *  lower. CI gates set on absolute score should keep the default. */
  scoring?: {
    densityModel?: "linear" | "exponential";
  };
  /** Slopsquat / hallucinated-package detector (`slopscan`) settings.
   *  - online: query the npm registry for existence/age/downloads (default true for the
   *    standalone tool; full_audit always runs offline-only regardless).
   *  - allow: package names to treat as intentional (e.g. private/unpublished or
   *    path-aliased imports) so they are never flagged as phantom imports. */
  slopscan?: {
    online?: boolean;
    allow?: string[];
  };
}

const DEFAULT_CONFIG: GuardVibeConfig = {
  rules: { disable: [], severity: {} },
  scan: { exclude: [], maxFileSize: 500 * 1024 },
  plugins: [],
  compliance: undefined,
};

const configCache = new Map<string, GuardVibeConfig>();

const SAFE_GIT_REF = /^[^-][\w./~^@{}+-]*$/;

function cloneDefaultConfig(): GuardVibeConfig {
  return {
    rules: { disable: [...DEFAULT_CONFIG.rules.disable], severity: { ...DEFAULT_CONFIG.rules.severity } },
    scan: { exclude: [...DEFAULT_CONFIG.scan.exclude], maxFileSize: DEFAULT_CONFIG.scan.maxFileSize },
    plugins: [...DEFAULT_CONFIG.plugins],
  };
}

function findGitRoot(startDir: string): string | null {
  let current = resolve(startDir);
  while (true) {
    if (existsSync(join(current, ".git"))) return current;
    const parent = dirname(current);
    if (parent === current) return null;
    current = parent;
  }
}

function traversalBoundary(startDir: string): string {
  const resolvedStart = resolve(startDir);
  const gitRoot = findGitRoot(resolvedStart);
  if (gitRoot) return gitRoot;

  const home = resolve(homedir());
  let current = resolvedStart;
  while (true) {
    if (current === home) return home;
    const parent = dirname(current);
    if (parent === current) return resolvedStart;
    current = parent;
  }
}

/**
 * Find .guardviberc by walking up from dir, stopping at the repository root
 * (`.git`), `$HOME`, or the start directory when neither boundary applies.
 */
function findConfigFile(startDir: string): string | null {
  let current = resolve(startDir);
  const boundary = traversalBoundary(current);

  while (true) {
    const candidate = join(current, ".guardviberc");
    try {
      readFileSync(candidate, "utf-8");
      return candidate;
    } catch {}
    if (current === boundary) break;
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return null;
}

function parseConfigContent(content: string): GuardVibeConfig {
  const parsed = JSON.parse(content);
  return {
    rules: {
      disable: Array.isArray(parsed.rules?.disable) ? parsed.rules.disable.filter((id: unknown) => typeof id === "string") : [],
      severity: typeof parsed.rules?.severity === "object" && parsed.rules.severity !== null
        ? parsed.rules.severity : {},
    },
    scan: {
      exclude: Array.isArray(parsed.scan?.exclude) ? parsed.scan.exclude.filter((item: unknown) => typeof item === "string") : [],
      maxFileSize: typeof parsed.scan?.maxFileSize === "number"
        ? parsed.scan.maxFileSize : DEFAULT_CONFIG.scan.maxFileSize,
    },
    plugins: Array.isArray(parsed.plugins) ? parsed.plugins.filter((item: unknown) => typeof item === "string") : [],
    compliance: parsed.compliance ? {
      frameworks: Array.isArray(parsed.compliance.frameworks) ? parsed.compliance.frameworks : [],
      failOn: parsed.compliance.failOn ?? "high",
      exceptions: Array.isArray(parsed.compliance.exceptions) ? parsed.compliance.exceptions : [],
      requiredControls: Array.isArray(parsed.compliance.requiredControls) ? parsed.compliance.requiredControls : undefined,
    } : undefined,
    authFunctions: Array.isArray(parsed.authFunctions) ? parsed.authFunctions : undefined,
    authExceptions: Array.isArray(parsed.authExceptions) ? parsed.authExceptions : undefined,
    scoring: parsed.scoring && typeof parsed.scoring === "object" ? {
      densityModel: parsed.scoring.densityModel === "exponential" ? "exponential" : "linear",
    } : undefined,
    slopscan: parsed.slopscan && typeof parsed.slopscan === "object" ? {
      online: typeof parsed.slopscan.online === "boolean" ? parsed.slopscan.online : undefined,
      allow: Array.isArray(parsed.slopscan.allow) ? parsed.slopscan.allow : undefined,
    } : undefined,
  };
}

function isCiSafeConfigEnabled(): boolean {
  return process.env.GUARDVIBE_CI_SAFE_CONFIG === "1"
    || Boolean(process.env.GITHUB_BASE_REF)
    || Boolean(process.env.GUARDVIBE_CI_BASE);
}

function isSafeGitRef(ref: string): boolean {
  return SAFE_GIT_REF.test(ref) && !ref.includes("..") && !/[\0\r\n]/.test(ref);
}

function gitShow(cwd: string, spec: string): string | null {
  try {
    return execFileSync("git", ["show", "--end-of-options", spec], {
      cwd,
      encoding: "utf-8",
      timeout: 10000,
      stdio: ["ignore", "pipe", "ignore"],
    });
  } catch {
    return null;
  }
}

function resolveCiBaseRef(cwd: string): string | null {
  const candidates = [
    process.env.GUARDVIBE_CI_BASE,
    process.env.GITHUB_BASE_REF ? `origin/${process.env.GITHUB_BASE_REF}` : undefined,
    process.env.GITHUB_BASE_REF,
    "origin/main",
    "main",
    "origin/master",
    "master",
  ].filter((value): value is string => typeof value === "string" && value.length > 0);

  for (const cand of candidates) {
    if (!isSafeGitRef(cand)) continue;
    try {
      const sha = execFileSync("git", ["rev-parse", "--verify", "--quiet", "--end-of-options", `${cand}^{commit}`], {
        cwd,
        encoding: "utf-8",
        timeout: 10000,
        stdio: ["ignore", "pipe", "ignore"],
      }).trim();
      if (sha) return cand;
    } catch {
      // Try the next candidate.
    }
  }
  return null;
}

function shouldUseBaseBranchConfig(configDir: string): boolean {
  if (!isCiSafeConfigEnabled()) return false;
  const cwdRoot = findGitRoot(process.cwd());
  const dirRoot = findGitRoot(configDir);
  return Boolean(cwdRoot && dirRoot && cwdRoot === dirRoot);
}

export interface ConfigDrift {
  changed: boolean;
  workingTreePath: string | null;
  baseRef: string | null;
}

export function detectConfigDrift(dir?: string): ConfigDrift {
  const configDir = resolve(dir || process.cwd());
  if (!shouldUseBaseBranchConfig(configDir)) {
    return { changed: false, workingTreePath: findConfigFile(configDir), baseRef: null };
  }

  const gitRoot = findGitRoot(configDir);
  if (!gitRoot) return { changed: false, workingTreePath: findConfigFile(configDir), baseRef: null };

  const baseRef = resolveCiBaseRef(gitRoot);
  if (!baseRef) return { changed: false, workingTreePath: findConfigFile(configDir), baseRef: null };

  const workingPath = findConfigFile(configDir);
  let workingContent = "";
  if (workingPath) {
    try { workingContent = readFileSync(workingPath, "utf-8"); } catch { workingContent = ""; }
  }
  const baseContent = gitShow(gitRoot, `${baseRef}:.guardviberc`) ?? "";
  return {
    changed: workingContent !== baseContent,
    workingTreePath: workingPath,
    baseRef,
  };
}

function loadWorkingTreeConfig(configDir: string): { config: GuardVibeConfig; configPath: string | null } {
  const configPath = findConfigFile(configDir);
  if (!configPath) return { config: cloneDefaultConfig(), configPath: null };

  try {
    const content = readFileSync(configPath, "utf-8");
    return { config: parseConfigContent(content), configPath };
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    console.error(`[guardvibe] Warning: failed to parse ${configPath} — ${reason}. Using default config; your .guardviberc settings are NOT applied.`);
    return { config: cloneDefaultConfig(), configPath };
  }
}

function loadBaseBranchConfig(configDir: string): GuardVibeConfig | null {
  const gitRoot = findGitRoot(configDir);
  if (!gitRoot) return null;
  const baseRef = resolveCiBaseRef(gitRoot);
  if (!baseRef) return null;

  const content = gitShow(gitRoot, `${baseRef}:.guardviberc`);
  if (content === null) return cloneDefaultConfig();

  try {
    return parseConfigContent(content);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    console.error(`[guardvibe] Warning: failed to parse base-branch .guardviberc — ${reason}. Using default config.`);
    return cloneDefaultConfig();
  }
}

export function loadConfig(dir?: string): GuardVibeConfig {
  const configDir = resolve(dir || process.cwd());
  const cached = configCache.get(configDir);
  if (cached) return cached;

  let resolvedConfig: GuardVibeConfig;

  if (shouldUseBaseBranchConfig(configDir)) {
    const baseConfig = loadBaseBranchConfig(configDir);
    if (baseConfig) {
      const drift = detectConfigDrift(configDir);
      if (drift.changed) {
        console.error(`[guardvibe] Warning: working-tree .guardviberc differs from ${drift.baseRef}; CI is using the base-branch config.`);
      }
      resolvedConfig = baseConfig;
      configCache.set(configDir, resolvedConfig);
      return resolvedConfig;
    }
  }

  resolvedConfig = loadWorkingTreeConfig(configDir).config;
  configCache.set(configDir, resolvedConfig);
  return resolvedConfig;
}

export function resetConfigCache(): void {
  configCache.clear();
}
