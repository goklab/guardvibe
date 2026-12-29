import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  parsePaginatedAlerts,
  classifyCodeScanningAlerts,
  classifyDependabotAlerts,
  runSecurityAlertsCheck,
} from "../../scripts/security-alerts.mjs";

describe("scripts/security-alerts", () => {
  describe("parsePaginatedAlerts", () => {
    it("flattens multi-page slurped arrays", () => {
      const raw = JSON.stringify([[{ number: 1 }, { number: 2 }], [{ number: 3 }]]);
      assert.deepEqual(parsePaginatedAlerts(raw), [{ number: 1 }, { number: 2 }, { number: 3 }]);
    });

    it("accepts an empty array or empty pages", () => {
      assert.deepEqual(parsePaginatedAlerts("[]"), []);
      assert.deepEqual(parsePaginatedAlerts("[[]]"), []);
    });

    it("fails closed on empty string, malformed JSON, or non-array payloads", () => {
      assert.throws(() => parsePaginatedAlerts(""), /Empty response/);
      assert.throws(() => parsePaginatedAlerts("{not-json"), /Malformed JSON/);
      assert.throws(() => parsePaginatedAlerts('{"message":"Resource not accessible"}'), /non-array/);
      assert.throws(() => parsePaginatedAlerts('[1, 2, 3]'), /Malformed/);
    });
  });

  describe("classifyCodeScanningAlerts", () => {
    it("skips Scorecard alerts of any severity and CodeQL alerts in tests/", () => {
      const res = classifyCodeScanningAlerts([
        { number: 61, tool: { name: "Scorecard" }, rule: { id: "BranchProtectionID", security_severity_level: "high" } },
        { number: 63, tool: { name: "Scorecard" }, rule: { id: "CodeReviewID", security_severity_level: "critical" } },
        {
          number: 60,
          tool: { name: "CodeQL" },
          rule: { id: "js/redos", security_severity_level: "high" },
          most_recent_instance: { location: { path: "tests/tools/audit-hardening.test.ts" } },
        },
        {
          number: 65,
          tool: { name: "CodeQL" },
          rule: { id: "js/info", security_severity_level: "medium" },
          most_recent_instance: { location: { path: "src/cli.ts" } },
        },
      ]);
      assert.equal(res.total, 4);
      assert.equal(res.blocking.length, 0);
      assert.equal(res.skipped.length, 4);
    });

    it("blocks on CodeQL high/critical alerts outside tests/ or without a file path", () => {
      const res = classifyCodeScanningAlerts([
        {
          number: 70,
          tool: { name: "CodeQL" },
          rule: { id: "js/command-line-injection", security_severity_level: "high" },
          most_recent_instance: { location: { path: "src/tools/run.ts" } },
        },
        {
          number: 71,
          tool: { name: "CodeQL" },
          rule: { id: "js/xss", security_severity_level: "critical" },
        },
      ]);
      assert.equal(res.blocking.length, 2);
      assert.equal(res.skipped.length, 0);
    });

    it("fails closed on high/critical alerts from unknown non-Scorecard tools", () => {
      const res = classifyCodeScanningAlerts([
        {
          number: 80,
          tool: { name: "Semgrep" },
          rule: { id: "semgrep.rce", security_severity_level: "high" },
          most_recent_instance: { location: { path: "src/index.ts" } },
        },
        {
          number: 81,
          tool: { name: "Semgrep" },
          rule: { id: "semgrep.note", security_severity_level: "low" },
          most_recent_instance: { location: { path: "src/index.ts" } },
        },
      ]);
      assert.equal(res.blocking.length, 1);
      assert.equal(res.blocking[0].number, 80);
      assert.equal(res.skipped.length, 1);
    });
  });

  describe("classifyDependabotAlerts", () => {
    it("blocks on open high/critical alerts and fails closed when severity is missing", () => {
      const res = classifyDependabotAlerts([
        { number: 1, state: "open", security_advisory: { severity: "high" }, dependency: { package: { name: "foo" } } },
        { number: 2, state: "open", security_advisory: { severity: "critical" }, dependency: { package: { name: "bar" } } },
        { number: 3, state: "open", dependency: { package: { name: "baz" } } },
        { number: 4, state: "fixed", security_advisory: { severity: "high" }, dependency: { package: { name: "old" } } },
        { number: 5, state: "open", security_advisory: { severity: "low" }, dependency: { package: { name: "minor" } } },
      ]);
      assert.equal(res.blocking.length, 3);
      assert.deepEqual(res.blocking.map((a) => a.number), [1, 2, 3]);
    });
  });

  describe("runSecurityAlertsCheck", () => {
    it("passes when only informational Scorecard alerts are open and Dependabot has 0 open high/critical", () => {
      const calls: string[] = [];
      const res = runSecurityAlertsCheck({
        repo: "goklab/guardvibe",
        ghRunner: (endpoint) => {
          calls.push(endpoint);
          if (endpoint.includes("/code-scanning/alerts")) {
            return JSON.stringify([[{ number: 61, tool: { name: "Scorecard" }, rule: { id: "BranchProtectionID", security_severity_level: "high" } }]]);
          }
          if (endpoint.includes("/dependabot/alerts?state=open")) {
            return JSON.stringify([[]]);
          }
          throw new Error(`unexpected endpoint: ${endpoint}`);
        },
      });
      assert.equal(res.ok, true);
      assert.equal(res.codeScanning.blocking.length, 0);
      assert.equal(res.codeScanning.skipped.length, 1);
      assert.equal(res.dependabot.blocking.length, 0);
      assert.equal(calls.length, 2);
    });

    it("fails closed when Dependabot API errors (e.g. HTTP 403)", () => {
      assert.throws(
        () =>
          runSecurityAlertsCheck({
            repo: "goklab/guardvibe",
            ghRunner: (endpoint) => {
              if (endpoint.includes("/code-scanning/alerts")) return "[]";
              throw new Error("gh: Resource not accessible by integration (HTTP 403)");
            },
          }),
        /HTTP 403/
      );
    });

    it("verifies non-empty Dependabot history when requested", () => {
      const res = runSecurityAlertsCheck({
        repo: "goklab/guardvibe",
        verifyDependabotHistory: true,
        ghRunner: (endpoint) => {
          if (endpoint.includes("state=fixed")) return JSON.stringify([[{ number: 1, state: "fixed" }, { number: 2, state: "fixed" }]]);
          return "[[]]";
        },
      });
      assert.equal(res.ok, true);
      assert.equal(res.fixedDependabotCount, 2);
    });

    it("rejects invalid repository formats", () => {
      const neverCalled = () => { throw new Error("should not call gh"); };
      assert.throws(() => runSecurityAlertsCheck({ repo: "../evil", ghRunner: neverCalled }), /Invalid repository format/);
      assert.throws(() => runSecurityAlertsCheck({ repo: "a/b/c", ghRunner: neverCalled }), /Invalid repository format/);
    });
  });
});
