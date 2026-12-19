import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { validatePlugin, discoverPlugins } from "../../src/plugins/loader.js";
import type { GuardVibePlugin } from "../../src/plugins/types.js";

describe("validatePlugin", () => {
  it("rejects rules whose pattern is missing the global flag", () => {
    const plugin: GuardVibePlugin = {
      name: "test-plugin", version: "1.0.0",
      rules: [{
        id: "T002", name: "No global", severity: "medium",
        owasp: "A05:2025", description: "Test",
        pattern: /test/, languages: ["javascript"], fix: "Fix",
      }],
    };
    const result = validatePlugin(plugin);
    assert.strictEqual(result.valid, true);
    assert.strictEqual(result.rules.length, 0);
    assert.ok(result.errors.some((error) => error.includes("T002")));
  });

  it("accepts valid plugin", () => {
    const plugin: GuardVibePlugin = {
      name: "test-plugin", version: "1.0.0",
      rules: [{
        id: "T001", name: "Test", severity: "medium",
        owasp: "A05:2025", description: "Test",
        pattern: /test/g, languages: ["javascript"], fix: "Fix",
      }],
    };
    const result = validatePlugin(plugin);
    assert.strictEqual(result.valid, true);
    assert.strictEqual(result.rules.length, 1);
  });

  it("rejects plugin without name", () => {
    const result = validatePlugin({ version: "1.0.0" } as any);
    assert.strictEqual(result.valid, false);
  });

  it("rejects plugin without version", () => {
    const result = validatePlugin({ name: "test" } as any);
    assert.strictEqual(result.valid, false);
  });

  it("filters out invalid rules", () => {
    const plugin: any = {
      name: "test", version: "1.0.0",
      rules: [
        { id: "T001", name: "Valid", severity: "high", owasp: "A01:2025", description: "d", pattern: /x/g, languages: ["javascript"], fix: "f" },
        { id: "T002", name: "Missing pattern" },
        "not a rule",
      ],
    };
    const result = validatePlugin(plugin);
    assert.strictEqual(result.valid, true);
    assert.strictEqual(result.rules.length, 1);
    assert.strictEqual(result.rules[0].id, "T001");
  });

  it("returns empty rules for plugin with no rules", () => {
    const plugin: GuardVibePlugin = { name: "empty", version: "1.0.0" };
    const result = validatePlugin(plugin);
    assert.strictEqual(result.valid, true);
    assert.strictEqual(result.rules.length, 0);
  });
});

describe("discoverPlugins", () => {
  it("returns empty array when no plugins found", async () => {
    const previous = process.env.GUARDVIBE_ALLOW_PLUGINS;
    process.env.GUARDVIBE_ALLOW_PLUGINS = "1";
    try {
      const plugins = await discoverPlugins("/nonexistent/path");
      assert.strictEqual(plugins.loaded.length, 0);
    } finally {
      if (previous === undefined) delete process.env.GUARDVIBE_ALLOW_PLUGINS;
      else process.env.GUARDVIBE_ALLOW_PLUGINS = previous;
    }
  });

  it("does not load plugins unless GUARDVIBE_ALLOW_PLUGINS=1", async () => {
    const previous = process.env.GUARDVIBE_ALLOW_PLUGINS;
    delete process.env.GUARDVIBE_ALLOW_PLUGINS;
    try {
      const plugins = await discoverPlugins("/nonexistent/path", ["./evil.mjs"]);
      assert.strictEqual(plugins.loaded.length, 0);
      assert.ok(plugins.errors.some((error) => error.includes("GUARDVIBE_ALLOW_PLUGINS")));
    } finally {
      if (previous === undefined) delete process.env.GUARDVIBE_ALLOW_PLUGINS;
      else process.env.GUARDVIBE_ALLOW_PLUGINS = previous;
    }
  });
});
