import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcessWithoutNullStreams } from "child_process";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const PROJECT_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI_PATH = join(PROJECT_ROOT, "src", "cli.ts");
const TSX_PATH = join(PROJECT_ROOT, "node_modules", "tsx", "dist", "loader.mjs");

const tempDirs: string[] = [];
const children: ChildProcessWithoutNullStreams[] = [];

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (children.length > 0) {
    const child = children.pop()!;
    child.kill("SIGTERM");
  }
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

async function withMcpServer<T>(cwd: string, fn: (call: (name: string, args: Record<string, unknown>) => Promise<string>) => Promise<T>): Promise<T> {
  const child = spawn(process.execPath, ["--import", TSX_PATH, CLI_PATH], {
    cwd,
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, NODE_NO_WARNINGS: "1", GUARDVIBE_NO_UPDATE_CHECK: "1" },
  });
  children.push(child);

  let buffer = "";
  const pending = new Map<number, { resolve: (value: string) => void; reject: (error: Error) => void }>();
  child.stdout.setEncoding("utf-8");
  child.stdout.on("data", (chunk: string) => {
    buffer += chunk;
    let newline = buffer.indexOf("\n");
    while (newline !== -1) {
      const line = buffer.slice(0, newline).trim();
      buffer = buffer.slice(newline + 1);
      if (line) {
        try {
          const message = JSON.parse(line) as { id?: number; result?: { content?: Array<{ text?: string }> }; error?: { message?: string } };
          if (typeof message.id === "number" && pending.has(message.id)) {
            const waiter = pending.get(message.id)!;
            pending.delete(message.id);
            if (message.error) waiter.reject(new Error(message.error.message ?? "MCP error"));
            else waiter.resolve(message.result?.content?.[0]?.text ?? "");
          }
        } catch {
          // Ignore non-JSON stdout from the server banner path.
        }
      }
      newline = buffer.indexOf("\n");
    }
  });

  const send = (payload: unknown) => {
    child.stdin.write(`${JSON.stringify(payload)}\n`);
  };

  const request = (id: number, method: string, params: unknown) =>
    new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Timed out waiting for MCP response ${id}`));
      }, 15000);
      pending.set(id, {
        resolve: (value) => {
          clearTimeout(timer);
          resolve(value);
        },
        reject: (error) => {
          clearTimeout(timer);
          reject(error);
        },
      });
      send({ jsonrpc: "2.0", id, method, params });
    });

  await request(1, "initialize", {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: { name: "guardvibe-test", version: "1.0.0" },
  });
  send({ jsonrpc: "2.0", method: "notifications/initialized" });

  const call = (name: string, args: Record<string, unknown>) =>
    request(pending.size + 10, "tools/call", { name, arguments: args });

  try {
    return await fn(call);
  } finally {
    child.kill("SIGTERM");
  }
}

describe("MCP path guards", () => {
  it("rejects a scan_directory baseline outside the allowed roots", async () => {
    const root = tempDir("gv-mcp-base-");
    const outside = tempDir("gv-mcp-base-out-");
    writeFileSync(join(root, "app.ts"), "export const x = 1;\n");
    const leak = "LEAKED_BASELINE_MARKER_9f3a";
    writeFileSync(join(outside, "baseline.json"), JSON.stringify({
      metadata: { scanId: leak, timestamp: "2026-01-01T00:00:00.000Z" },
      baseline: [{ id: leak, file: leak, line: 1, severity: "high" }],
    }));

    const text = await withMcpServer(root, (call) =>
      call("scan_directory", { path: root, format: "json", baseline: join(outside, "baseline.json") }),
    );
    assert.match(text, /outside the allowed project roots/);
    assert.equal(text.includes(leak), false);
  });

  it("does not read a changed symlink that points outside the repository", async () => {
    const root = tempDir("gv-mcp-link-");
    const outside = tempDir("gv-mcp-link-out-");
    execFileSync("git", ["init"], { cwd: root });
    execFileSync("git", ["config", "user.email", "test@test.com"], { cwd: root });
    execFileSync("git", ["config", "user.name", "Test"], { cwd: root });
    writeFileSync(join(root, "app.ts"), "export const x = 1;\n");
    execFileSync("git", ["add", "."], { cwd: root });
    execFileSync("git", ["commit", "-m", "init"], { cwd: root });
    execFileSync("git", ["branch", "-M", "main"], { cwd: root });

    const leak = "eval('LEAKED_SYMLINK_MARKER_7c21')";
    writeFileSync(join(outside, "secret.ts"), `${leak};\n`);
    symlinkSync(join(outside, "secret.ts"), join(root, "alias.ts"));
    execFileSync("git", ["add", "alias.ts"], { cwd: root });
    execFileSync("git", ["commit", "-m", "add symlink"], { cwd: root });

    const text = await withMcpServer(root, (call) =>
      call("scan_changed_files", { path: root, base: "HEAD~1", format: "json", diff_aware: false }),
    );
    assert.equal(text.includes("LEAKED_SYMLINK_MARKER_7c21"), false);
    assert.equal(text.includes(leak), false);
  });

  it("rejects scan_file on a symlink", async () => {
    const root = tempDir("gv-mcp-scan-file-");
    writeFileSync(join(root, "app.ts"), "export const x = 1;\n");
    symlinkSync(join(root, "app.ts"), join(root, "alias.ts"));
    const text = await withMcpServer(root, (call) =>
      call("scan_file", { file_path: join(root, "alias.ts"), format: "json" }),
    );
    assert.match(text, /not a readable file|outside the allowed project roots/);
  });
});
