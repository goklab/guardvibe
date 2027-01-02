import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { analyzeCode } from "../../src/tools/check-code.js";
import { cveVersionRules } from "../../src/data/rules/cve-versions.js";
import { owaspRules } from "../../src/data/rules/index.js";
import { parseLockedVersions } from "../../src/utils/lockfile-versions.js";

function scan(content: string | object, file = "package-lock.json") {
  const text = typeof content === "string" ? content : JSON.stringify(content, null, 2);
  return analyzeCode(text, "json", undefined, file, undefined, cveVersionRules)
    .map(f => ({ id: f.rule.id, line: f.line, match: f.match }));
}
const ids = (content: string | object, file?: string) => scan(content, file).map(f => f.id);

describe("lockfile installed versions", () => {
  for (const file of ["package-lock.json", "npm-shrinkwrap.json"]) {
    it("ignores declared ranges in " + file + " when installed versions are fixed", () => {
      const content = {
        lockfileVersion: 3,
        packages: {
          "": { dependencies: { domutils: "^3.2.2" }, optionalDependencies: { sharp: "^0.34.0" } },
          "node_modules/astro": { version: "7.2.8", optionalDependencies: { sharp: "^0.34.0" } },
          "node_modules/css-select": { version: "5.1.0", dependencies: { domutils: "^3.2.2" } },
          "node_modules/other": {
            version: "1.0.0",
            devDependencies: { sharp: "0.34.0" },
            peerDependencies: { domutils: "3.2.2" },
          },
          "node_modules/sharp": { version: "0.35.6" },
          "node_modules/domutils": { version: "4.2.0" },
        },
      };
      const found = ids(content, file);
      assert.ok(!found.includes("VG1120"));
      assert.ok(!found.includes("VG1396"));
    });

    it("reports vulnerable installed versions at their version lines in " + file, () => {
      const text = JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "": {},
          "node_modules/sharp": { version: "0.35.3" },
          "node_modules/domutils": { version: "4.2.0" },
          "node_modules/cheerio/node_modules/domutils": { version: "3.1.0" },
        },
      }, null, 2);
      const found = scan(text, file);
      const lines = text.split("\n");
      const sharp = found.filter(f => f.id === "VG1120");
      const dom = found.filter(f => f.id === "VG1396");
      assert.equal(sharp.length, 1);
      assert.equal(lines[sharp[0].line - 1].trim(), '"version": "0.35.3"');
      assert.equal(dom.length, 1);
      assert.equal(lines[dom[0].line - 1].trim(), '"version": "3.1.0"');
    });
  }

  it("uses the modern entries when a v2 lockfile also contains legacy entries", () => {
    const content = {
      lockfileVersion: 2,
      packages: { "node_modules/sharp": { version: "0.35.6" } },
      dependencies: { sharp: { version: "0.34.0" } },
    };
    assert.ok(!ids(content).includes("VG1120"));
  });

  it("checks installed versions in v1 lockfiles, including nested packages", () => {
    const safe = {
      lockfileVersion: 1,
      dependencies: {
        sharp: { version: "0.35.6", requires: { domutils: "^3.2.2" } },
        domutils: { version: "4.2.0" },
      },
    };
    assert.deepEqual(ids(safe).filter(id => id === "VG1120" || id === "VG1396"), []);
    const unsafe = {
      lockfileVersion: 1,
      dependencies: {
        sharp: { version: "0.34.2" },
        cheerio: { version: "1.0.0", dependencies: { domutils: { version: "3.2.2" } } },
      },
    };
    assert.ok(ids(unsafe).includes("VG1120"));
    assert.ok(ids(unsafe).includes("VG1396"));
  });

  it("uses the actual package name for aliases", () => {
    const v3 = { lockfileVersion: 3, packages: { "node_modules/image-lib": { name: "sharp", version: "0.34.0" } } };
    const v1 = { lockfileVersion: 1, dependencies: { "image-lib": { version: "npm:sharp@0.34.0" } } };
    assert.ok(ids(v3).includes("VG1120"));
    assert.ok(ids(v1).includes("VG1120"));
  });

  it("keeps checking declared versions in package.json", () => {
    const found = ids({ dependencies: { sharp: "^0.34.0", domutils: "^3.2.2" } }, "package.json");
    assert.ok(found.includes("VG1120"));
    assert.ok(found.includes("VG1396"));
  });

  it("checks installed versions in Yarn and pnpm lockfiles", () => {
    const yarn = [
      "# yarn lockfile v1",
      "",
      "sharp@^0.34.0:",
      '  version "0.35.6"',
      "  dependencies:",
      '    domutils "^3.2.2"',
      "",
      '"domutils@^3.0.0":',
      '  version "3.1.0"',
    ].join("\n");
    assert.deepEqual(ids(yarn, "yarn.lock").filter(id => ["VG1120", "VG1396"].includes(id)), ["VG1396"]);

    const berry = [
      "__metadata:",
      "  version: 8",
      "",
      '"sharp@npm:^0.34.0":',
      "  version: 0.34.1",
    ].join("\n");
    assert.ok(ids(berry, "yarn.lock").includes("VG1120"));

    const pnpm = [
      "lockfileVersion: '9.0'",
      "importers:",
      "  .:",
      "    dependencies:",
      "      sharp@0.34.0: ignored",
      "packages:",
      "  sharp@0.35.6:",
      "    resolution: {integrity: abc}",
      "  domutils@3.1.0:",
      "    resolution: {integrity: abc}",
      "snapshots:",
      "  sharp@0.35.6: {}",
      "  domutils@3.1.0: {}",
    ].join("\n");
    assert.deepEqual(ids(pnpm, "pnpm-lock.yaml").filter(id => ["VG1120", "VG1396"].includes(id)), ["VG1396"]);
    const oldPnpm = "lockfileVersion: 5.4\npackages:\n  /sharp/0.34.0:\n    dev: false\n  /@scope/pkg/1.2.3:\n    dev: false\n";
    assert.deepEqual(parseLockedVersions(oldPnpm, "pnpm-lock.yaml")?.map(p => [p.name, p.version]), [["sharp", "0.34.0"], ["@scope/pkg", "1.2.3"]]);
  });

  it("does not treat declarations in malformed lockfiles as installed versions", () => {
    assert.deepEqual(ids('{ "dependencies": { "sharp": "^0.34.0" }, ', "package-lock.json"), []);
  });

  it("shares installed-version checks across dependency rules", () => {
    const text = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": {},
        "node_modules/parent": {
          version: "1.0.0",
          dependencies: { axios: "1.0.0", zod: "3.25.76", "@tanstack/react-router": "1.0.0" },
        },
      },
    }, null, 2);
    const findings = analyzeCode(text, "json", undefined, "package-lock.json", undefined, owaspRules);
    const dependencyIds = new Set([...cveVersionRules.map(r => r.id), "VG1056", "VG1074"]);
    assert.deepEqual(findings.filter(f => dependencyIds.has(f.rule.id)), []);

    const installed = JSON.stringify({
      lockfileVersion: 3,
      packages: { "node_modules/zod": { version: "3.25.0" } },
    }, null, 2);
    const manifest = JSON.stringify({ dependencies: { zod: "3.25.0" } });
    const expected = ids(manifest, "package.json").filter(id => !/^VG9(?:0\d|1\d|2\d|3[01])$/.test(id));
    assert.ok(expected.length > 0);
    for (const id of expected) assert.ok(ids(installed).includes(id), id);
  });

  it("preserves lockfile-specific malware detection", () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: { "node_modules/@exla/rudder": { version: "5.1.49" } },
    });
    const found = analyzeCode(lock, "json", undefined, "package-lock.json");
    assert.ok(found.some(f => f.rule.id === "VG1406"));
  });
});
