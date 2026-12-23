// Compares every pinned action with its tag: in `uses: actions/<name>@<SHA> # v1.2.3` the SHA must
// be what tag v1.2.3 of that repository points to. GitHub also serves commits of forks under the
// name of the original repository, so a well-formed pin can still be foreign code.
// Asks github.com, so it is a CI step of its own and not part of `npm run check`.
// scripts/check-workflows.mjs refuses other spellings of `uses:`; a line this script cannot read
// is a failure here too.
// Usage: node scripts/check-action-pins.mjs [dir]   (default .github/workflows)
// Prints one line per pin or problem and exits 1 if there is a problem or no pin at all.
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

/** Name and version go into the arguments of git: only plain characters, only full versions. */
const USES =
  /^ *(?:- )?uses: +actions\/(?!\.{1,2}[/@])([A-Za-z0-9_.-]+)(?:\/[A-Za-z0-9_./-]+)?@([0-9a-f]{40}) +# *(v\d+\.\d+\.\d+)(?: .*)?$/;

/** @returns {{ pins: { where: string, action: string, sha: string, version: string }[], problems: string[] }} */
export function readPins(text, file) {
  const pins = [];
  const problems = [];
  text.split(/\r?\n/).forEach((line, i) => {
    if (line.trim().startsWith("#") || !/\buses\b["']?\s*:/i.test(line)) return;
    const where = `${file}:${i + 1}`;
    const m = USES.exec(line);
    if (m) pins.push({ where, action: m[1], sha: m[2], version: m[3] });
    else problems.push(`${where}: not of the form \`uses: actions/<name>@<SHA> # v1.2.3\``);
  });
  return { pins, problems };
}

/**
 * Compares a pin with the output of `git ls-remote` for its tag (`<SHA>\t<ref>` lines). An
 * annotated tag has two: the tag object and, as `<ref>^{}`, the commit.
 * @returns {string | null} null when the SHA is the tag or its commit, else the reason
 */
export function pinProblem({ sha, version }, lsRemote) {
  const refs = new Map(lsRemote.split(/\r?\n/).map((line) => line.split("\t").reverse()));
  const tag = refs.get(`refs/tags/${version}`);
  const commit = refs.get(`refs/tags/${version}^{}`);
  if (!tag) return `the repository has no tag ${version}`;
  return sha === tag || sha === commit ? null : `${version} is ${commit ?? tag}, not ${sha}`;
}

/**
 * @param {{ name: string, text: string }[]} files
 * @param {(action: string, version: string) => string} lsRemote output of `git ls-remote`, throws on failure
 * @returns {{ passed: string[], problems: string[] }}
 */
export function checkPins(files, lsRemote) {
  const passed = [];
  const problems = [];
  const distinct = new Map();
  for (const { name, text } of files) {
    const read = readPins(text, name);
    problems.push(...read.problems);
    for (const pin of read.pins) {
      const id = `${pin.action}@${pin.sha} ${pin.version}`;
      if (!distinct.has(id)) distinct.set(id, pin);
    }
  }
  if (distinct.size === 0) problems.push("no pinned action found");
  for (const pin of distinct.values()) {
    let problem;
    try {
      problem = pinProblem(pin, lsRemote(pin.action, pin.version));
    } catch (e) {
      problem = `git ls-remote failed: ${(e.stderr || e.message).trim()}`;
    }
    if (problem) problems.push(`${pin.where}: actions/${pin.action}: ${problem}`);
    else passed.push(`actions/${pin.action} ${pin.version} is ${pin.sha}`);
  }
  return { passed, problems };
}

function gitLsRemote(action, version) {
  const tag = `refs/tags/${version}`;
  return execFileSync("git", ["ls-remote", `https://github.com/actions/${action}`, tag, `${tag}^{}`], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 60_000,
    // GitHub asks for a login when a repository does not exist: fail, no prompt and no dialog
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_ASKPASS: "" },
  });
}

function main() {
  const dir = process.argv[2] ?? ".github/workflows";
  let files;
  try {
    files = readdirSync(dir)
      .filter((n) => /\.ya?ml$/.test(n))
      .sort()
      .map((name) => ({ name, text: readFileSync(join(dir, name), "utf8") }));
  } catch (e) {
    console.log(`${dir}: cannot read the workflows (${e.code ?? e.message})`);
    process.exit(1);
  }
  const { passed, problems } = checkPins(files, gitLsRemote);
  for (const line of passed) console.log(`ok   ${line}`);
  for (const line of problems) console.log(`FAIL ${line}`);
  process.exit(problems.length ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
