// Release guard (plan 15): the tag must be exactly "v" + the version in
// src-tauri/tauri.conf.json and in the workspace Cargo.toml ([workspace.package]).
// Usage: node scripts/release-guard.mjs <tag>   -> exit 0, or exit 1 with the reason.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const TAG = /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;

/** @returns {string | null} null when the tag matches both versions, else the reason */
export function checkVersion(tag, confVersion, cargoVersion) {
  if (typeof tag !== "string" || !TAG.test(tag)) {
    return `tag ${JSON.stringify(tag)} is not of the form vMAJOR.MINOR.PATCH`;
  }
  const version = tag.slice(1);
  if (confVersion !== version) {
    return `tag ${tag} does not match version ${confVersion} in src-tauri/tauri.conf.json`;
  }
  if (cargoVersion !== version) {
    return `tag ${tag} does not match version ${cargoVersion} in Cargo.toml [workspace.package]`;
  }
  return null;
}

/** The `version` of the `[workspace.package]` table; throws when there is none. */
export function cargoWorkspaceVersion(toml) {
  let inTable = false;
  for (const raw of toml.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith("[")) {
      inTable = line === "[workspace.package]";
      continue;
    }
    if (!inTable) continue;
    const m = /^version\s*=\s*"([^"]*)"\s*(#.*)?$/.exec(line);
    if (m) return m[1];
  }
  throw new Error("Cargo.toml has no version in [workspace.package]");
}

function main() {
  const tag = process.argv[2];
  try {
    const conf = JSON.parse(readFileSync("src-tauri/tauri.conf.json", "utf8")).version;
    const cargo = cargoWorkspaceVersion(readFileSync("Cargo.toml", "utf8"));
    const why = checkVersion(tag, conf, cargo);
    if (why) {
      console.error(`release guard: ${why}`);
      process.exit(1);
    }
    console.log(`release guard: ${tag} matches tauri.conf.json and Cargo.toml`);
  } catch (e) {
    console.error(`release guard: ${e.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
