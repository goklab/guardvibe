/**
 * One-time, polite GitHub star prompt for interactive CLI use.
 *
 * Shown at most once per user, on stderr only, after a human-readable run of
 * scan / check / audit / diff / secure-this in an interactive terminal.
 * Always silent in CI, MCP stdio mode, machine-readable output, when
 * GUARDVIBE_NO_STAR_PROMPT is set, or when the "already shown" marker cannot
 * be persisted. Never throws.
 */

import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export const STAR_PROMPT_MESSAGE =
  "If GuardVibe helped, consider starring us on GitHub: https://github.com/goklab/guardvibe (shown once; set GUARDVIBE_NO_STAR_PROMPT=1 to disable)";

export const CLI_DISCLAIMER_LINE =
  "Provided AS IS under Apache-2.0, without warranty. Findings are not guaranteed to be complete; you are responsible for your code.";

/** Commands whose human-readable output may be followed by the prompt. */
export const STAR_PROMPT_COMMANDS = new Set([
  "scan",
  "check",
  "audit",
  "diff",
  "secure-this",
  "secure_this",
]);

const CI_ENV_VARS = [
  "CI",
  "GITHUB_ACTIONS",
  "GITLAB_CI",
  "CIRCLECI",
  "BUILDKITE",
  "JENKINS_URL",
  "TF_BUILD",
];

const MACHINE_FORMATS = new Set(["json", "sarif", "agent"]);

export interface StarPromptContext {
  /** CLI arguments after the node binary and script (process.argv.slice(2)). */
  argv: string[];
  /** True when the process runs the MCP stdio server. */
  mcpMode?: boolean;
  env?: NodeJS.ProcessEnv;
  stdoutIsTTY?: boolean;
  stderrIsTTY?: boolean;
  /** Override for the marker file location (tests). */
  markerPath?: string;
  write?: (text: string) => void;
}

function isTruthy(value: string | undefined): boolean {
  if (value === undefined) return false;
  const v = value.trim().toLowerCase();
  return v !== "" && v !== "0" && v !== "false";
}

function flagValue(argv: string[], name: string): string | undefined {
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === `--${name}`) return argv[i + 1] ?? "";
    if (a.startsWith(`--${name}=`)) return a.slice(name.length + 3);
  }
  return undefined;
}

function hasFlag(argv: string[], name: string): boolean {
  return argv.some((a) => a === `--${name}` || a.startsWith(`--${name}=`));
}

/** Resolve the persistent marker file path. */
export function starPromptMarkerPath(env: NodeJS.ProcessEnv = process.env): string {
  if (env.GUARDVIBE_STAR_PROMPT_FILE) return env.GUARDVIBE_STAR_PROMPT_FILE;
  const base = env.XDG_CONFIG_HOME && env.XDG_CONFIG_HOME.trim() !== ""
    ? env.XDG_CONFIG_HOME
    : join(env.HOME || homedir(), ".config");
  return join(base, "guardvibe", "star-prompted");
}

/** Pure decision: should the prompt be shown in this context (ignoring the marker)? */
export function shouldShowStarPrompt(ctx: StarPromptContext): boolean {
  const env = ctx.env ?? process.env;
  const argv = ctx.argv;

  if (ctx.mcpMode) return false;
  // MCP stdio server: no arguments and stdin is not a terminal.
  if (argv.length === 0) return false;

  const command = argv[0];
  if (!STAR_PROMPT_COMMANDS.has(command)) return false;

  const stdoutTTY = ctx.stdoutIsTTY ?? Boolean(process.stdout.isTTY);
  const stderrTTY = ctx.stderrIsTTY ?? Boolean(process.stderr.isTTY);
  if (!stdoutTTY || !stderrTTY) return false;

  for (const key of CI_ENV_VARS) {
    if (isTruthy(env[key])) return false;
  }
  const disable = (env.GUARDVIBE_NO_STAR_PROMPT ?? "").trim().toLowerCase();
  if (disable === "1" || disable === "true") return false;

  const rest = argv.slice(1);
  const format = flagValue(rest, "format");
  if (format !== undefined && MACHINE_FORMATS.has(format.trim().toLowerCase())) return false;
  if (hasFlag(rest, "output")) return false;
  if (hasFlag(rest, "help") || rest.includes("-h")) return false;

  return true;
}

/**
 * Show the prompt once if the context allows it. Returns true when shown.
 * Never throws: any filesystem or stream error is swallowed.
 */
export function maybeShowStarPrompt(ctx: StarPromptContext): boolean {
  try {
    if (!shouldShowStarPrompt(ctx)) return false;
    const marker = ctx.markerPath ?? starPromptMarkerPath(ctx.env ?? process.env);
    if (existsSync(marker)) return false;
    // Persist first: if the marker cannot be written, stay silent rather than
    // risk showing the prompt on every run.
    mkdirSync(dirname(marker), { recursive: true });
    writeFileSync(marker, new Date().toISOString() + "\n", { flag: "wx" });
    const write = ctx.write ?? ((text: string) => process.stderr.write(text));
    write("\n  " + STAR_PROMPT_MESSAGE + "\n  " + CLI_DISCLAIMER_LINE + "\n");
    return true;
  } catch {
    return false;
  }
}

/**
 * Register the prompt to run when the CLI process exits, so it appears after
 * the command output even when the command ends with process.exit().
 */
export function registerStarPromptOnExit(argv: string[], mcpMode = false): void {
  try {
    if (!shouldShowStarPrompt({ argv, mcpMode })) return;
    process.once("exit", () => {
      maybeShowStarPrompt({ argv, mcpMode });
    });
  } catch {
    /* never break the CLI */
  }
}
