import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { calculateScore, scoreToGrade, CRITICAL_SCORE_CAP, HIGH_SCORE_CAP } from "../../src/utils/scoring.js";
import { bannerFields, securityBanner } from "../../src/utils/banner.js";

describe("calculateScore", () => {
  it("returns 100 for no findings", () => {
    assert.equal(calculateScore(0, 0, 0, 100), 100);
    assert.equal(calculateScore(0, 0, 0, 0), 100);
  });

  it("keeps a single critical finding in grade C regardless of project size", () => {
    for (const files of [0, 1, 10, 135, 1000]) {
      assert.equal(calculateScore(1, 0, 0, files), 69);
    }
    assert.equal(scoreToGrade(calculateScore(1, 0, 0, 1)), "C");
  });

  it("uses weighted penalties with diminishing returns", () => {
    assert.equal(calculateScore(2, 0, 0), 63);
    assert.equal(calculateScore(3, 0, 0), 60);
    assert.equal(calculateScore(0, 1, 0), HIGH_SCORE_CAP);
    assert.equal(calculateScore(0, 0, 1), 98);
    assert.equal(calculateScore(1, 2, 6), 62);
    assert.equal(calculateScore(10, 8, 2), 46);

    const c = [0, 1, 2, 3, 4].map(n => calculateScore(n, 0, 0));
    for (let i = 2; i < c.length - 1; i++) {
      assert.ok(c[i] - c[i + 1] <= c[i - 1] - c[i]);
    }
    assert.ok(100 - calculateScore(0, 0, 1) > calculateScore(0, 0, 1) - calculateScore(0, 0, 2) - 1);
    assert.ok(calculateScore(1, 0, 0) < calculateScore(0, 1, 0));
    assert.ok(calculateScore(0, 1, 0) < calculateScore(0, 0, 1));
  });

  it("is deterministic, bounded and monotonic", () => {
    for (let c = 0; c <= 6; c++) {
      for (let h = 0; h <= 6; h++) {
        for (const m of [0, 1, 5, 20]) {
          const s = calculateScore(c, h, m, 1);
          assert.ok(Number.isInteger(s) && s >= 1 && s <= 100);
          assert.equal(s, calculateScore(c, h, m, 500));
          assert.ok(calculateScore(c + 1, h, m) <= s);
          assert.ok(calculateScore(c, h + 1, m) <= s);
          assert.ok(calculateScore(c, h, m + 1) <= s);
          if (c > 0) assert.ok(s <= CRITICAL_SCORE_CAP);
          if (h > 0) assert.ok(s <= HIGH_SCORE_CAP);
        }
      }
    }
    assert.ok(calculateScore(50, 100, 1000, 1) > 0);
  });

  it("accepts legacy configuration values with the same result", () => {
    for (const densityModel of ["linear", "exponential"] as const) {
      assert.equal(calculateScore(0, 0, 0, 100, { densityModel }), 100);
      assert.equal(calculateScore(1, 2, 3, 1, { densityModel }), calculateScore(1, 2, 3));
    }
  });

  it("handles invalid counts", () => {
    assert.equal(calculateScore(-1, NaN, -5), 100);
  });

  it("uses the same score and grade in banners", () => {
    const input = { total: 1, critical: 1, high: 0, medium: 0 };
    assert.deepEqual(bannerFields(input), { score: 69, grade: "C" });
    assert.match(securityBanner(input), /C \(69\/100\)/);
    assert.match(securityBanner({ total: 2, critical: 0, high: 0, medium: 0, score: 70 }), /C \(70\/100\)/);
  });
});

describe("scoreToGrade boundaries", () => {
  it("90+ is A", () => assert.equal(scoreToGrade(90), "A"));
  it("75-89 is B", () => {
    assert.equal(scoreToGrade(75), "B");
    assert.equal(scoreToGrade(89), "B");
  });
  it("50-74 is C", () => {
    assert.equal(scoreToGrade(50), "C");
    assert.equal(scoreToGrade(74), "C");
  });
  it("25-49 is D", () => {
    assert.equal(scoreToGrade(25), "D");
    assert.equal(scoreToGrade(49), "D");
  });
  it("under 25 is F", () => {
    assert.equal(scoreToGrade(24), "F");
    assert.equal(scoreToGrade(0), "F");
  });
});
