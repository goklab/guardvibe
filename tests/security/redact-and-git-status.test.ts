import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "child_process";
import { mkdtempSync, rmSync, writeFileSync } from "fs";
import { join } from "path";
import { tmpdir } from "os";
import { redactSecret } from "../../src/utils/redact-secret.js";
import { scanContent, scanSecrets } from "../../src/tools/scan-secrets.js";

const tempDirs: string[] = [];

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

describe("secret redaction", () => {
  it("does not leak the first 40 characters of a secret", () => {
    const secret = "AKIAIOSFODNN7EXAMPLEKEYMATERIALEXTRA";
    const redacted = redactSecret(secret);
    assert.equal(redacted.includes(secret.slice(0, 40)), false);
    assert.match(redacted, /ch\)$/);
    assert.ok(redacted.includes(String(secret.length)));
  });

  it("scanContent stores a redacted match", () => {
    const findings = scanContent("AWS_KEY=AKIAIOSFODNN7EXAMPLE", ".env");
    const aws = findings.find((finding) => finding.provider === "AWS Access Key");
    assert.ok(aws);
    assert.equal(aws!.match.includes("AKIAIOSFODNN7EXAMPLE"), false);
    assert.equal(aws!.match.includes("AKIAIOSFODNN7EXAMPL"), false);
  });
});

describe("untracked unignored secrets", () => {
  afterEach(() => {
    while (tempDirs.length > 0) {
      rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it("does not treat an untracked, unignored .env as protected", () => {
    const repo = tempDir("gv-untracked-");
    execFileSync("git", ["init"], { cwd: repo });
    execFileSync("git", ["config", "user.email", "test@test.com"], { cwd: repo });
    execFileSync("git", ["config", "user.name", "Test"], { cwd: repo });
    writeFileSync(join(repo, "README.md"), "hello\n");
    execFileSync("git", ["add", "README.md"], { cwd: repo });
    execFileSync("git", ["commit", "-m", "init"], { cwd: repo });
    writeFileSync(join(repo, ".env"), "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n");

    const parsed = JSON.parse(scanSecrets(repo, true, "json"));
    const aws = parsed.findings.find((finding: { provider: string }) => finding.provider === "AWS Access Key");
    assert.ok(aws);
    assert.equal(aws.gitStatus, "untracked-unignored");
    assert.notEqual(aws.severity, "low");
    assert.equal(parsed.summary.blocked, true);
  });
});
