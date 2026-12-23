// Checks the npm lock files before anything trusts them. `npm ci` downloads whatever address a
// lock file names and does not compare the package inside with the entry's name, and a lock file
// diff is folded away in a pull request. So every entry must come from the npm registry address
// that belongs to its own name and version, with a sha512 hash.
// Usage: node scripts/check-lockfiles.mjs <package-lock.json...>
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

const REGISTRY = "https://registry.npmjs.org/";
const NAME = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/i;
const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const SHA512 = /^sha512-[A-Za-z0-9+/]{86}==$/;

// Packages installed under another name (`npm:` aliases): folder name -> real package. The name
// inside a lock file entry proves nothing, so a new alias has to be added here by hand.
const ALIASES = new Map([["@typescript/old", "typescript"]]);

/** Checks one parsed lock file. Returns the problems as text, empty when it is fine. */
export function checkLockfile(lock) {
  if (lock?.lockfileVersion !== 3 || typeof lock.packages !== "object" || lock.packages === null) {
    return ["not a lock file of version 3"];
  }
  const problems = [];
  let checked = 0;
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (path === "") continue; // the project itself
    checked++;
    const at = path.lastIndexOf("node_modules/");
    const folder = at < 0 ? "" : path.slice(at + "node_modules/".length);
    if (!NAME.test(folder)) {
      problems.push(`${path}: not a package folder`);
      continue;
    }
    const name = ALIASES.get(folder) ?? folder;
    if (entry.name !== undefined && entry.name !== name) {
      problems.push(`${path}: is the package ${JSON.stringify(entry.name)} under another name (unknown alias)`);
      continue;
    }
    if (typeof entry.version !== "string" || !VERSION.test(entry.version)) {
      problems.push(`${path}: no exact version`);
      continue;
    }
    const expected = `${REGISTRY}${name}/-/${name.split("/").pop()}-${entry.version}.tgz`;
    if (entry.resolved !== expected) {
      problems.push(`${path}: resolved is ${JSON.stringify(entry.resolved)}, expected ${expected}`);
    }
    if (typeof entry.integrity !== "string" || !SHA512.test(entry.integrity)) {
      problems.push(`${path}: no sha512 integrity`);
    }
  }
  if (checked === 0) problems.push("no packages found");
  return problems;
}

/** Files next to the lock file that make npm ignore it or fetch from another registry. */
export function checkFolder(dir) {
  const problems = [];
  if (existsSync(join(dir, "npm-shrinkwrap.json"))) problems.push("npm-shrinkwrap.json would be used instead");
  const npmrc = join(dir, ".npmrc");
  if (existsSync(npmrc) && /registry/i.test(readFileSync(npmrc, "utf8"))) problems.push(".npmrc sets a registry");
  return problems;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const files = process.argv.slice(2);
  if (files.length === 0) {
    console.error("usage: node scripts/check-lockfiles.mjs <package-lock.json...>");
    process.exit(2);
  }
  let bad = false;
  for (const file of files) {
    const problems = [...checkFolder(dirname(file)), ...checkLockfile(JSON.parse(readFileSync(file, "utf8")))];
    for (const problem of problems) {
      console.error(`${file}: ${problem}`);
      bad = true;
    }
  }
  process.exit(bad ? 1 : 0);
}
