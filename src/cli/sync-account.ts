import { readFileSync } from "node:fs";
import {
  maskKey, removeCredential, resolveCredential, saveCredential,
  syncConfigPath, validKeyFormat,
} from "../utils/dashboard-sync.js";
import { parseArgs, getStringFlag } from "./args.js";

function status(): void {
  const credential = resolveCredential();
  if (!credential) {
    console.log("Dashboard sync is off. Run: npx guardvibe login <key>");
    return;
  }
  const source = credential.source === "config" ? syncConfigPath() : credential.source;
  console.log("Dashboard sync is on.");
  console.log("Key: " + maskKey(credential.key));
  console.log("Source: " + source);
}

export function runLogin(args: string[]): void {
  if (args.includes("--status")) {
    status();
    return;
  }
  const { flags, positional } = parseArgs(args);
  let key = positional[0] ?? "";
  if (key === "-") {
    try { key = readFileSync(0, "utf8").trim(); } catch { key = ""; }
  }
  key = key.trim();
  if (!key || positional.length > 1 || !validKeyFormat(key)) {
    console.error("Usage: guardvibe login <key> [--project <name>]");
    console.error("You can also pass the key through stdin: guardvibe login -");
    process.exitCode = 1;
    return;
  }
  try {
    const project = getStringFlag(flags, "project")?.trim();
    const path = saveCredential(key, project || undefined);
    console.log("Saved key " + maskKey(key) + " to " + path);
    console.log("Scan metadata will now sync to the dashboard automatically.");
    const active = resolveCredential();
    if (active && active.source !== "config") {
      console.log("The " + active.source + " environment variable currently takes precedence.");
    }
  } catch {
    console.error("Could not save the key to the user configuration directory.");
    process.exitCode = 1;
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

export function runWhoami(): void {
  status();
}
