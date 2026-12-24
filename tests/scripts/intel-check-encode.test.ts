import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { encodePackageName } from "../../scripts/intel-check.mjs";

// Regression for CodeQL js/incomplete-sanitization: the registry URL encoded
// only the first "/" of a package name.

describe("intel-check encodePackageName", () => {
  it("leaves unscoped names unchanged", () => {
    assert.equal(encodePackageName("next"), "next");
  });

  it("encodes the slash in a scoped name", () => {
    assert.equal(encodePackageName("@clerk/nextjs"), "@clerk%2fnextjs");
  });

  it("encodes every slash when there are several", () => {
    assert.equal(encodePackageName("a/b/c"), "a%2fb%2fc");
    assert.equal(encodePackageName("@scope/name/extra"), "@scope%2fname%2fextra");
  });

  it("keeps other characters, including percent signs and backslashes", () => {
    assert.equal(encodePackageName("@scope/na%2fme"), "@scope%2fna%2fme");
    assert.equal(encodePackageName("a\\/b"), "a\\%2fb");
  });
});
