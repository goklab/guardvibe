/**
 * Single source of truth for security score / grade calculation.
 * The score depends only on finding counts, independently of project size.
 */

export type DensityModel = "linear" | "exponential";

export interface ScoreOptions {
  /** Retained for configuration compatibility. Both values use the same formula. */
  densityModel?: DensityModel;
}

/** Severity caps. */
export const CRITICAL_SCORE_CAP = 69; // 1+ critical -> cannot exceed C
export const HIGH_SCORE_CAP = 75;     // 1+ high -> cannot exceed B

function count(value: number): number {
  return Number.isFinite(value) && value > 0 ? Math.floor(value) : 0;
}

export function calculateScore(
  critical: number,
  high: number,
  medium: number,
  _fileCount: number = 1,
  _options?: ScoreOptions,
): number {
  const c = count(critical);
  const h = count(high);
  const m = count(medium);

  const penalty =
    (c > 0 ? 45 + 15 * Math.sqrt(c - 1) : 0) +
    8 * Math.sqrt(h) +
    2 * Math.sqrt(m);

  let score = Math.round(10000 / (100 + penalty));
  if (c > 0) score = Math.min(score, CRITICAL_SCORE_CAP);
  if (h > 0) score = Math.min(score, HIGH_SCORE_CAP);
  return Math.max(1, Math.min(100, score));
}

export function scoreToGrade(score: number): string {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 50) return "C";
  if (score >= 25) return "D";
  return "F";
}
