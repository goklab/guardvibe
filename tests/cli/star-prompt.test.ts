import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  CLI_DISCLAIMER_LINE,
  STAR_PROMPT_MESSAGE,
  maybeShowStarPrompt,
  shouldShowStarPrompt,
  starPromptMarkerPath,
} from "../../src/cli/star-prompt.js";

let dir: string;
let marker: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "guardvibe-star-"));
  marker = join(dir, "cfg", "guardvibe", "star-prompted");
});

afterEach(() => {
  try { chmodSync(dir, 0o700); } catch { /* ignore */ }
  rmSync(dir, { recursive: true, force: true });
});

function run(argv: string[], extra: Record<string, unknown> = {}) {
  const out: string[] = [];
  const shown = maybeShowStarPrompt({
    argv,
    env: {},
    stdoutIsTTY: true,
    stderrIsTTY: true,
    markerPath: marker,
    write: (s) => out.push(s),
    ...extra,
  });
  return { shown, out };
}

describe("star prompt", () => {
  it("shows once on an interactive TTY for human-readable commands", () => {
    for (const cmd of ["scan", "check", "audit", "diff", "secure-this"]) {
      rmSync(marker, { force: true });
      const { shown, out } = run([cmd, "."]);
      assert.equal(shown, true, cmd);
      assert.equal(out.length, 1);
      assert.ok(out[0].includes(STAR_PROMPT_MESSAGE));
      assert.ok(out[0].includes(CLI_DISCLAIMER_LINE));
      assert.ok(existsSync(marker));
    }
  });

  it("writes the exact one-line message", () => {
    assert.equal(
      STAR_PROMPT_MESSAGE,
      "If GuardVibe helped, consider starring us on GitHub: https://github.com/goklab/guardvibe (shown once; set GUARDVIBE_NO_STAR_PROMPT=1 to disable)",
    );
  });

  it("is silent when stdout or stderr is not a TTY", () => {
    assert.equal(run(["scan", "."], { stdoutIsTTY: false }).shown, false);
    assert.equal(run(["scan", "."], { stderrIsTTY: false }).shown, false);
    assert.equal(existsSync(marker), false);
  });

  it("is silent in CI environments", () => {
    for (const key of ["CI", "GITHUB_ACTIONS", "GITLAB_CI", "CIRCLECI", "BUILDKITE", "JENKINS_URL", "TF_BUILD"]) {
      assert.equal(run(["scan", "."], { env: { [key]: "true" } }).shown, false, key);
    }
    assert.equal(run(["scan", "."], { env: { CI: "false" } }).shown, true);
  });

  it("is silent when GUARDVIBE_NO_STAR_PROMPT is 1 or true", () => {
    assert.equal(run(["scan", "."], { env: { GUARDVIBE_NO_STAR_PROMPT: "1" } }).shown, false);
    assert.equal(run(["scan", "."], { env: { GUARDVIBE_NO_STAR_PROMPT: "true" } }).shown, false);
  });

  it("is silent for machine-readable formats", () => {
    for (const f of ["json", "sarif", "agent"]) {
      assert.equal(run(["scan", ".", "--format", f]).shown, false, f);
      assert.equal(run(["audit", ".", `--format=${f}`]).shown, false, f);
    }
    assert.equal(run(["scan", ".", "--format", "markdown"]).shown, true);
  });

  it("is silent when --output is given", () => {
    assert.equal(run(["scan", ".", "--output", "r.md"]).shown, false);
    assert.equal(run(["scan", ".", "--output=r.md"]).shown, false);
  });

  it("is silent in MCP stdio mode", () => {
    assert.equal(run(["scan", "."], { mcpMode: true }).shown, false);
    assert.equal(run([]).shown, false);
    assert.equal(shouldShowStarPrompt({ argv: [], stdoutIsTTY: true, stderrIsTTY: true, env: {} }), false);
  });

  it("is silent for commands outside the human-readable set", () => {
    for (const cmd of ["init", "doctor", "hook", "ci", "--help"]) {
      assert.equal(run([cmd]).shown, false, cmd);
    }
  });

  it("shows only once per user (marker persists)", () => {
    const first = run(["scan", "."]);
    assert.equal(first.shown, true);
    const second = run(["audit", "."]);
    assert.equal(second.shown, false);
    assert.equal(second.out.length, 0);
  });

  it("stays silent and never throws on a read-only config directory", () => {
    const ro = join(dir, "ro");
    mkdirSync(ro);
    chmodSync(ro, 0o500);
    const { shown, out } = run(["scan", "."], { markerPath: join(ro, "guardvibe", "star-prompted") });
    assert.equal(shown, false);
    assert.equal(out.length, 0);
  });

  it("stays silent when the marker path is blocked by a file", () => {
    const blocker = join(dir, "blocker");
    writeFileSync(blocker, "x");
    const { shown } = run(["scan", "."], { markerPath: join(blocker, "star-prompted") });
    assert.equal(shown, false);
  });

  it("resolves the marker path from XDG_CONFIG_HOME, HOME, or override", () => {
    assert.equal(starPromptMarkerPath({ XDG_CONFIG_HOME: "/x" }), "/x/guardvibe/star-prompted");
    assert.equal(starPromptMarkerPath({ HOME: "/home/u" }), "/home/u/.config/guardvibe/star-prompted");
    assert.equal(starPromptMarkerPath({ GUARDVIBE_STAR_PROMPT_FILE: "/tmp/m", XDG_CONFIG_HOME: "/x" }), "/tmp/m");
  });
});
