/**
 * Endpoints that are public by design. Auth rules and auth-coverage must not
 * treat these as missing-authentication findings.
 */

const PUBLIC_PATH_RE =
  /^\/(?:api\/)?(?:login|signin|sign-in|signup|sign-up|register|logout|webhook|webhooks|health|healthz|status|ping|ready|live|metrics|favicon(?:\.ico)?|robots(?:\.txt)?|sitemap(?:\.xml)?|callback|oauth|auth\/callback)(?:\/|$)/i;

const PUBLIC_PAGE_RE =
  /^\/(?:login|signin|sign-in|signup|sign-up|register|logout)(?:\/|$)/i;

const PRIVATE_PAGE_RE = /^\/(?:dashboard|admin|account|settings|app)(?:\/|$)/i;

/** Extract a quoted route path from an Express-style VG002 match, if present. */
export function routePathFromMatch(match: string): string | null {
  const m = /['"](\/[^'"]*)['"]/.exec(match);
  return m ? m[1] : null;
}

export function isPublicHttpPath(urlPath: string): boolean {
  if (!urlPath) return false;
  if (urlPath === "/") return true;
  return PUBLIC_PATH_RE.test(urlPath);
}

export function isPublicFilePath(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/");
  return /(?:^|\/)(?:login|signin|sign-in|signup|sign-up|register|logout|webhook|webhooks|health|healthz)(?:\/|\.|$)/i.test(normalized);
}

/**
 * Auth-coverage: pages and routes that should not be reported as high-severity
 * unprotected surfaces. Private app areas still require a guard.
 */
export function isIntentionallyPublicRoute(urlPath: string, method: string): boolean {
  if (isPublicHttpPath(urlPath)) return true;
  if (method === "PAGE") {
    if (urlPath === "/") return true;
    if (PRIVATE_PAGE_RE.test(urlPath)) return false;
    if (PUBLIC_PAGE_RE.test(urlPath)) return true;
  }
  return false;
}
