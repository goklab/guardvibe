/**
 * Central secret redaction for scan findings and reports.
 *
 * Never emit a long prefix of the raw secret. Keep a short recognizable prefix,
 * the last four characters, and the original length so operators can still
 * identify which credential leaked without reconstructing it.
 */

const DEFAULT_PREFIX_LEN = 3;
const DEFAULT_SUFFIX_LEN = 4;

export function redactSecret(value: string): string {
  if (typeof value !== "string" || value.length === 0) return value;

  const length = value.length;
  if (length <= DEFAULT_SUFFIX_LEN) {
    return `… (${length} ch)`;
  }

  const prefixLen = Math.min(DEFAULT_PREFIX_LEN, length - DEFAULT_SUFFIX_LEN);
  const prefix = value.slice(0, prefixLen);
  const suffix = value.slice(-DEFAULT_SUFFIX_LEN);
  return `${prefix}…${suffix} (${length} ch)`;
}

/** Redact the value side of a `KEY=value` / `KEY: value` assignment, if present. */
export function redactSecretAssignment(line: string): string {
  const match = line.trimEnd().match(/^(\s*[A-Za-z_][\w.-]*\s*[=:]\s*)(?:(['"])(.*)\2|(\S.*))?$/);
  if (!match) return redactSecret(line);
  const [, key, quote = "", quotedVal, bareVal] = match;
  const rawValue = quotedVal ?? bareVal ?? "";
  return `${key}${quote}${redactSecret(rawValue)}${quote}`;
}
