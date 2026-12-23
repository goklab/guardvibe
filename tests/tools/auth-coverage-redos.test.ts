import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseMiddlewareMatchers, parseProtectedRouteMatchers } from "../../src/tools/auth-coverage.js";

// CWE-1333 regression: extractStringLiterals (array form) and the string matcher
// form of parseMiddlewareMatchers used backtracking regexes that took seconds on
// short inputs of backslashes and quotes that never closed.
// The replacements must keep the old results and finish in linear time.

const BS = "\\";
// c8 (V8 coverage) instruments every statement and slows these scans ~2-3x
// (CI test (22): 200k chars took 94.7 ms), so the wall-clock budget is relaxed
// only while coverage is collecting. A real O(2^n) ReDoS takes seconds here.
const LIMIT_MS = process.env.NODE_V8_COVERAGE ? 300 : 50;

function timed<T>(fn: () => T): { value: T; ms: number } {
  const t = performance.now();
  const value = fn();
  return { value, ms: performance.now() - t };
}

describe("auth-coverage ReDoS regression (CWE-1333)", () => {
  describe("behaviour preserved", () => {
    it("parses string, array and template matchers", () => {
      assert.deepEqual(parseMiddlewareMatchers('export const config = { matcher: "/dashboard/:path*" };'), ["/dashboard/:path*"]);
      assert.deepEqual(parseMiddlewareMatchers("matcher: '/a'"), ["/a"]);
      assert.deepEqual(parseMiddlewareMatchers("matcher: " + "`" + "/b" + "`"), ["/b"]);
      assert.deepEqual(parseMiddlewareMatchers("matcher: [\"/a\", '/b', " + "`" + "/c" + "`" + "]"), ["/a", "/b", "/c"]);
    });

    it("keeps escaped quotes and collapses escaped backslashes", () => {
      assert.deepEqual(parseMiddlewareMatchers('matcher: ["/a' + BS + '"b", "/c' + BS + BS + '.png"]'), ["/a" + BS + '"b', "/c" + BS + ".png"]);
      assert.deepEqual(parseMiddlewareMatchers('matcher: ["/x, y]", "/z"]'), ["/x, y]", "/z"]);
    });

    it("string form: trailing escaped quotes close the literal (greedy)", () => {
      assert.deepEqual(parseMiddlewareMatchers('matcher: "' + BS + '"' + BS + '"'), [BS + '"' + BS]);
    });

    it("array form: literal ending in escaped backslash", () => {
      assert.deepEqual(parseMiddlewareMatchers('matcher: ["/c' + BS + BS + '"]'), ["/c" + BS]);
    });

    it("array form: escaped quotes swallow the closing bracket (unchanged)", () => {
      assert.deepEqual(parseMiddlewareMatchers('matcher: ["' + BS + '"' + BS + '"]'), []);
    });

    it("string form does not cross line terminators", () => {
      assert.deepEqual(parseMiddlewareMatchers('matcher: "/a\n/b"'), []);
    });

    it("returns [] for unterminated literals", () => {
      assert.deepEqual(parseMiddlewareMatchers('matcher: "/abc'), []);
      assert.deepEqual(parseMiddlewareMatchers('matcher: ["/abc'), []);
    });

    it("parses createRouteMatcher lists", () => {
      assert.deepEqual(parseProtectedRouteMatchers('const p = createRouteMatcher(["/dashboard(.*)", "/api(.*)"]);'), ["/dashboard(.*)", "/api(.*)"]);
    });
  });

  describe("malicious inputs finish under 50 ms at >= 100,000 chars", () => {
    const N = 100_000;
    const cases: Array<[string, (s: string) => string[], string]> = [
      ["string form: unclosed quote + backslash/quote runs", parseMiddlewareMatchers, 'matcher: "' + (BS + '"').repeat(N / 2)],
      ["array form (extractStringLiterals): unclosed quote + backslash/quote runs", parseMiddlewareMatchers, 'matcher: ["' + (BS + '"').repeat(N / 2) + "]"],
      ["array form: unclosed quote, all backslashes", parseMiddlewareMatchers, 'matcher: ["' + BS.repeat(N) + "]"],
      ["array form: unclosed bracket + backslashes", parseMiddlewareMatchers, "matcher: [" + BS.repeat(N)],
      ["createRouteMatcher: backslash/quote runs", parseProtectedRouteMatchers, 'createRouteMatcher(["' + (BS + '"').repeat(N / 2) + "]"],
    ];
    for (const [name, fn, input] of cases) {
      it(name, () => {
        assert(input.length >= N);
        fn(input.slice(0, 200)); // warm-up
        const { ms } = timed(() => fn(input));
        assert(ms < LIMIT_MS, name + ": took " + ms.toFixed(1) + " ms");
      });
    }

    it("scales linearly (4x input stays well under quadratic growth)", () => {
      const mk = (n: number) => 'matcher: "' + (BS + '"').repeat(n);
      parseMiddlewareMatchers(mk(1000));
      const a = timed(() => parseMiddlewareMatchers(mk(50_000))).ms;
      const b = timed(() => parseMiddlewareMatchers(mk(200_000))).ms;
      assert(b < LIMIT_MS, "200k chars took " + b.toFixed(1) + " ms");
      assert(b < Math.max(a, 1) * 16, "growth not linear: " + a.toFixed(2) + " -> " + b.toFixed(2) + " ms");
    });
  });
});
