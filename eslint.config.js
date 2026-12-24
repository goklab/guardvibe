import tseslint from "typescript-eslint";
import regexpPlugin from "eslint-plugin-regexp";
import securityPlugin from "eslint-plugin-security";

export default tseslint.config(
  tseslint.configs.recommended,
  securityPlugin.configs.recommended,
  {
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: {
      regexp: regexpPlugin,
    },
    rules: {
      "@typescript-eslint/no-unused-vars": [
        "error",
        { argsIgnorePattern: "^_", varsIgnorePattern: "^_" },
      ],
      "@typescript-eslint/no-explicit-any": "warn",

      // Blocking ReDoS & regex correctness rules (eslint-plugin-regexp)
      "regexp/no-super-linear-backtracking": "error",
      "regexp/no-misleading-capturing-group": "error",
      "regexp/no-empty-lookarounds-assertion": "error",
      "regexp/no-obscure-range": "error",
      "regexp/no-invalid-regexp": "error",
      "regexp/no-empty-alternative": "error",
      "regexp/no-dupe-characters-character-class": "warn",

      // Blocking high-signal security rules (eslint-plugin-security)
      "security/detect-eval-with-expression": "error",
      "security/detect-child-process": "error",
      "security/detect-pseudoRandomBytes": "error",
      "security/detect-bidi-characters": "error",
      "security/detect-buffer-noassert": "error",
      "security/detect-disable-mustache-escape": "error",
      "security/detect-new-buffer": "error",
      "security/detect-no-csrf-before-method-override": "error",
      "security/detect-possible-timing-attacks": "error",

      // Disabled noisy rules with documented justification:
      // - detect-object-injection: 137 false positives on typed TS Record/Map indexing
      // - detect-non-literal-fs-filename: 182 false positives (CLI/MCP scanner reads user paths)
      // - detect-unsafe-regex: superseded by regexp/no-super-linear-backtracking
      "security/detect-object-injection": "off",
      "security/detect-non-literal-fs-filename": "off",
      "security/detect-unsafe-regex": "off",
      "security/detect-non-literal-regexp": "warn",
    },
  },
  {
    // Declarative security rule regex definitions (750 patterns).
    // Runtime ReDoS safety is enforced on every pattern by tests/meta/redos.test.ts
    // and tests/fuzz/rules-redos.test.ts against pathological inputs.
    files: ["src/data/rules/**/*.ts"],
    rules: {
      "regexp/no-super-linear-backtracking": "off",
    },
  },
  {
    ignores: ["build/**", "node_modules/**", "tests/**"],
  }
);
