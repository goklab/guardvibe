import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { authExceptionToRegex, analyzeAuthCoverage } from "../../src/tools/auth-coverage.js";

// Regression for CodeQL js/incomplete-sanitization: authExceptions paths were
// turned into a regex by escaping only "/", so other regex metacharacters in a
// configured path were interpreted as regex syntax.

const BS = "\\";

describe("authExceptions regex sanitization", () => {
  it("escapes every slash-free metacharacter, not just slashes", () => {
    const re = authExceptionToRegex("/docs/v1.0/file+name");
    assert.equal(re.test("/docs/v1.0/file+name"), true);
    assert.equal(re.test("/docs/v1X0/file+name"), false, "dot must be literal");
    assert.equal(re.test("/docs/v1.0/filename"), false, "plus must be literal");
  });

  it("handles several metacharacters in one path", () => {
    const re = authExceptionToRegex("/a.b/(c)/d|e/^f$/g{2}");
    assert.equal(re.test("/a.b/(c)/d|e/^f$/g{2}"), true);
    assert.equal(re.test("/axb/(c)/d|e/^f$/g22"), false);
  });

  it("treats backslashes literally", () => {
    const re = authExceptionToRegex("/a" + BS + ".b");
    assert.equal(re.test("/a" + BS + ".b"), true);
    assert.equal(re.test("/a" + BS + "Xb"), false);
    assert.equal(re.test("/a.b"), false);
  });

  it("does not throw on unbalanced brackets or parentheses", () => {
    assert.doesNotThrow(() => authExceptionToRegex("/broken["));
    assert.doesNotThrow(() => authExceptionToRegex("/open("));
    assert.equal(authExceptionToRegex("/broken[").test("/broken["), true);
    assert.equal(authExceptionToRegex("/open(").test("/open("), true);
  });

  it("keeps [param] dynamic segments as [^/]+ and escapes the rest", () => {
    const re = authExceptionToRegex("/blog/[slug]/v1.0/[id]");
    assert.equal(re.test("/blog/[slug]/v1.0/[id]"), true);
    assert.equal(re.test("/blog/hello/v1.0/42"), true);
    assert.equal(re.test("/blog/hello/v1X0/42"), false, "literal part stays literal");
    assert.equal(re.test("/blog/a/b/v1.0/42"), false, "dynamic segment does not cross /");
  });

  it("anchors the match", () => {
    const re = authExceptionToRegex("/blog");
    assert.equal(re.test("/blog"), true);
    assert.equal(re.test("/x/blog"), false);
    assert.equal(re.test("/blogx"), false);
  });

  it("analyzeAuthCoverage does not except routes matched only via regex metacharacters", () => {
    const routeFiles = [
      { path: "app/v1X0/page.tsx", content: "export default function P() { return null; }" },
      { path: "app/v1.0/page.tsx", content: "export default function P() { return null; }" },
      { path: "app/broken[/page.tsx", content: "export default function P() { return null; }" },
    ];
    const report = analyzeAuthCoverage(routeFiles, "", undefined, [
      { path: "/v1.0", reason: "public" },
      { path: "/broken[", reason: "public" },
    ]);
    assert.equal(report.routes.find(r => r.urlPath === "/v1.0")?.hasAuthGuard, true);
    assert.equal(report.routes.find(r => r.urlPath === "/v1X0")?.hasAuthGuard, false, "dot in exception must not act as wildcard");
    assert.equal(report.routes.find(r => r.urlPath === "/broken[")?.hasAuthGuard, true);
  });
});
