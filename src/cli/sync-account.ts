import { readFileSync } from "node:fs";
import { StringDecoder } from "node:string_decoder";
import {
  removeCredential, resolveCredential, saveCredential,
  syncConfigPath, validKeyFormat,
} from "../utils/dashboard-sync.js";
import { parseArgs, getStringFlag } from "./args.js";

const WHOAMI_ENDPOINT = "https://www.guardvibe.dev/api/account/whoami";
const PROMPT = "Paste your GuardVibe license key and press Enter: ";

class Cancelled extends Error {}

interface AccountInfo {
  email_masked: string;
  plan: string | null;
  label: string | null;
}

type Verification =
  | { ok: true; info: AccountInfo }
  | { ok: false; kind: "rejected" | "unavailable"; message: string };

interface SecretInput {
  isTTY?: boolean;
  isRaw?: boolean;
  setRawMode(mode: boolean): unknown;
  on(event: string, listener: (...args: any[]) => void): unknown;
  removeListener(event: string, listener: (...args: any[]) => void): unknown;
  pause(): unknown;
  unref?(): unknown;
}

interface SecretOutput {
  write(text: string): unknown;
}

type PromptResult =
  | { status: "ok"; key: string }
  | { status: "empty" }
  | { status: "cancelled" };

export function readSecret(
  input: SecretInput = process.stdin,
  output: SecretOutput = process.stdout,
): Promise<PromptResult> {
  return new Promise((resolve, reject) => {
    const wasRaw = Boolean(input.isRaw);
    const decoder = new StringDecoder("utf8");
    let chars: string[] = [];
    let attempts = 0;
    let done = false;
    let escape = 0;
    let skipLF = false;

    const restore = () => {
      try { input.setRawMode(wasRaw); } catch { /* terminal closed */ }
    };
    const onSignal = () => finish({ status: "cancelled" });
    const onEnd = () => finish({ status: "cancelled" });
    const onError = (error: Error) => {
      if (done) return;
      cleanup();
      reject(error);
    };

    function cleanup(): void {
      done = true;
      input.removeListener("data", onData);
      input.removeListener("end", onEnd);
      input.removeListener("close", onEnd);
      input.removeListener("error", onError);
      process.removeListener("SIGINT", onSignal);
      process.removeListener("SIGTERM", onSignal);
      process.removeListener("SIGHUP", onSignal);
      process.removeListener("exit", restore);
      input.pause();
      input.unref?.();
      restore();
      chars = [];
      output.write("\n");
    }

    function finish(result: PromptResult): void {
      if (done) return;
      cleanup();
      resolve(result);
    }

    function onData(chunk: Buffer | string): void {
      const text = typeof chunk === "string" ? chunk : decoder.write(chunk);
      for (const ch of text) {
        if (done) return;
        const code = ch.codePointAt(0) ?? 0;
        if (code === 3) {
          finish({ status: "cancelled" });
          return;
        }
        if (skipLF) {
          skipLF = false;
          if (ch === "\n") continue;
        }
        if (escape === 1) {
          escape = ch === "[" ? 2 : ch === "O" ? 3 : 0;
          continue;
        }
        if (escape === 2) {
          if (code >= 0x40 && code <= 0x7e) escape = 0;
          continue;
        }
        if (escape === 3) {
          escape = 0;
          continue;
        }
        if (code === 27) {
          escape = 1;
          continue;
        }
        if (ch === "\r" || ch === "\n") {
          skipLF = ch === "\r";
          const key = chars.join("").trim();
          if (key) {
            finish({ status: "ok", key });
            return;
          }
          attempts++;
          chars = [];
          output.write("\n");
          if (attempts >= 3) {
            finish({ status: "empty" });
            return;
          }
          output.write("No key entered. Paste your license key:\n" + PROMPT);
          continue;
        }
        if (code === 4) {
          finish({ status: "cancelled" });
          return;
        }
        if (code === 8 || code === 127) {
          if (chars.length > 0) {
            chars.pop();
            output.write("\b \b");
          }
          continue;
        }
        if (code === 21) {
          if (chars.length > 0) output.write("\b \b".repeat(chars.length));
          chars = [];
          continue;
        }
        if (code < 32 || (code >= 127 && code <= 159)) continue;
        if (chars.length < 8192) {
          chars.push(ch);
          output.write("•");
        }
      }
    }

    try {
      input.setRawMode(true);
      input.on("data", onData);
      input.on("end", onEnd);
      input.on("close", onEnd);
      input.on("error", onError);
      process.on("SIGINT", onSignal);
      process.on("SIGTERM", onSignal);
      process.on("SIGHUP", onSignal);
      process.on("exit", restore);
      output.write(PROMPT);
    } catch (error) {
      cleanup();
      reject(error);
    }
  });
}

function cleanText(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const text = Array.from(value).filter(ch => {
    const code = ch.codePointAt(0) ?? 0;
    return code >= 32 && !(code >= 127 && code <= 159);
  }).join("").trim();
  return text ? text.slice(0, 160) : null;
}

async function verifyKey(key: string, external?: AbortSignal): Promise<Verification> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let abort: (() => void) | undefined;
  try {
    const interrupted = new Promise<never>((_, reject) => {
      abort = () => {
        controller.abort();
        reject(external?.aborted ? new Cancelled() : new Error("timeout"));
      };
      if (external?.aborted) {
        abort();
        return;
      }
      external?.addEventListener("abort", abort, { once: true });
      timer = setTimeout(abort, 10000);
    });
    const request = (async (): Promise<Verification> => {
      const response = await fetch(WHOAMI_ENDPOINT, {
        method: "GET",
        headers: { Authorization: "Bearer " + key, Accept: "application/json" },
        redirect: "error",
        signal: controller.signal,
      });
      let body: any = null;
      try { body = await response.json(); } catch (error) {
        if (controller.signal.aborted) throw error;
      }
      if (response.status === 401 || response.status === 403) {
        const message = body?.error === "expired_key"
          ? "This license key has expired."
          : body?.error === "revoked_key"
            ? "This license key has been revoked."
            : "The license key was rejected. It may be invalid, expired or revoked.";
        return { ok: false, kind: "rejected", message };
      }
      if (response.status === 429) {
        return { ok: false, kind: "unavailable", message: "Too many sign-in attempts. Wait a minute and try again." };
      }
      if (!response.ok) {
        return {
          ok: false, kind: "unavailable",
          message: "The GuardVibe server is unavailable (HTTP " + response.status + "). Try again later.",
        };
      }
      const email = cleanText(body?.email_masked);
      if (!email || !email.includes("…@")) {
        return { ok: false, kind: "unavailable", message: "The GuardVibe server returned an unexpected response. Try again later." };
      }
      return {
        ok: true,
        info: { email_masked: email, plan: cleanText(body.plan), label: cleanText(body.label) },
      };
    })();
    return await Promise.race([request, interrupted]);
  } catch (error) {
    if (external?.aborted || error instanceof Cancelled) throw new Cancelled();
    return {
      ok: false, kind: "unavailable",
      message: "Network error: could not reach the GuardVibe server. Check your connection and try again.",
    };
  } finally {
    if (timer) clearTimeout(timer);
    if (abort) external?.removeEventListener("abort", abort);
  }
}

function confirmation(info: AccountInfo, key: string): string {
  const plan = info.label || (info.plan ? info.plan.charAt(0).toUpperCase() + info.plan.slice(1) : "Account");
  return "Signed in as " + info.email_masked + " · " + plan + " · key ••••" + key.slice(-4)
    + " · scans will sync to your dashboard";
}

function localStatus(): void {
  const credential = resolveCredential();
  if (!credential) {
    console.log("Dashboard sync is off. Run: npx guardvibe login <key>");
    return;
  }
  const source = credential.source === "config" ? syncConfigPath() : credential.source;
  console.log("Dashboard sync is on.");
  console.log("Key: ****");
  console.log("Source: " + source);
}

export async function runLogin(args: string[]): Promise<void> {
  if (args.includes("--status")) {
    await runWhoami();
    return;
  }
  const { flags, positional } = parseArgs(args);
  let key = positional[0] ?? "";
  const interactive = Boolean(process.stdin.isTTY) && positional.length <= 1
    && (positional.length === 0 || key === "-");

  if (interactive) {
    try {
      const result = await readSecret();
      if (result.status === "cancelled") {
        process.exitCode = 130;
        return;
      }
      if (result.status === "empty") {
        console.error("No key entered. Run \x60guardvibe login\x60 again when you have your key from https://www.guardvibe.dev/account/license");
        process.exitCode = 1;
        return;
      }
      key = result.key;
    } catch {
      console.error("Could not read the license key from the terminal. Nothing was saved.");
      process.exitCode = 1;
      return;
    }
  } else if (key === "-" && positional.length === 1) {
    try { key = readFileSync(0, "utf8").trim(); } catch { key = ""; }
  } else if (positional.length === 0) {
    console.error("Usage: guardvibe login [key] [--project <name>]");
    console.error("You can also pass the key through stdin: guardvibe login -");
    process.exitCode = 1;
    return;
  }

  key = key.trim();
  if (positional.length > 1) {
    console.error("Too many arguments. Usage: guardvibe login [key] [--project <name>]");
    process.exitCode = 1;
    return;
  }
  if (!key) {
    console.error("No key entered. Nothing was saved.");
    process.exitCode = 1;
    return;
  }
  if (!validKeyFormat(key)) {
    console.error("Invalid license key format. Copy the complete key from https://www.guardvibe.dev/account/license and try again.");
    process.exitCode = 1;
    return;
  }

  const controller = new AbortController();
  const onSignal = () => controller.abort();
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);
  process.on("SIGHUP", onSignal);
  try {
    const result = await verifyKey(key, controller.signal);
    if (controller.signal.aborted) throw new Cancelled();
    if (!result.ok) {
      console.error(result.message + " Nothing was saved.");
      process.exitCode = 1;
      return;
    }
    try {
      const project = getStringFlag(flags, "project")?.trim();
      saveCredential(key, project || undefined);
      console.log(confirmation(result.info, key));
      const active = resolveCredential();
      if (active && active.source !== "config") {
        console.log("The " + active.source + " environment variable currently takes precedence.");
      }
    } catch {
      console.error("Could not save the key to the user configuration directory.");
      process.exitCode = 1;
    }
  } catch (error) {
    if (error instanceof Cancelled) {
      process.stdout.write("\n");
      process.exitCode = 130;
    } else {
      console.error("Could not sign in. Nothing was saved.");
      process.exitCode = 1;
    }
  } finally {
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
    process.removeListener("SIGHUP", onSignal);
  }
}

export function runLogout(): void {
  try {
    const removed = removeCredential();
    console.log(removed ? "Removed the saved dashboard key." : "No saved dashboard key.");
    const active = resolveCredential();
    if (active) {
      console.log("Dashboard sync is still enabled by the " + active.source + " environment variable.");
    }
  } catch {
    console.error("Could not remove the saved dashboard key.");
    process.exitCode = 1;
  }
}

export async function runWhoami(): Promise<void> {
  const credential = resolveCredential();
  if (!credential) {
    localStatus();
    return;
  }
  if (!validKeyFormat(credential.key)) {
    localStatus();
    console.error("Invalid license key format.");
    process.exitCode = 1;
    return;
  }
  const result = await verifyKey(credential.key);
  if (result.ok) {
    console.log(confirmation(result.info, credential.key));
    const source = credential.source === "config" ? syncConfigPath() : credential.source;
    console.log("Source: " + source);
    return;
  }
  localStatus();
  if (result.kind === "rejected") {
    console.error(result.message);
    process.exitCode = 1;
  } else {
    console.error(result.message + " Showing local settings.");
  }
}
