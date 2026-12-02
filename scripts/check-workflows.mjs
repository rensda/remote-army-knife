// Workflow policy check (plan 15). Line-based reader, no YAML dependency.
// Usage: node scripts/check-workflows.mjs [dir]   (default .github/workflows)
// Prints one line per violation `<file>:<line>: <rule>` and exits 1 if there is any.
import { readdirSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";

/** Per file: job -> permission entries (`name: write`) that job may have. */
const ALLOWED_WRITES = {
  "release.yml": {
    draft: ["contents: write"],
    "attest-windows": ["id-token: write", "attestations: write"],
    "attest-macos": ["id-token: write", "attestations: write"],
  },
  "audit.yml": {
    audit: ["issues: write"],
  },
};

const indentOf = (l) => l.length - l.trimStart().length;
const isBlank = (l) => l.trim() === "" || l.trim().startsWith("#");
const stripComment = (l) => l.replace(/\s+#.*$/, "").trimEnd();

/** @returns {string[]} violations as `<file>:<line>: <rule>` */
export function checkWorkflow(text, file) {
  const lines = text.split(/\r?\n/);
  const name = basename(file);
  const out = [];
  const add = (i, rule) => out.push(`${file}:${i + 1}: ${rule}`);

  let section = ""; // current top-level key
  let job = null; // current job id under `jobs:`
  let permIndent = -1; // indent of the `permissions:` key being read (-1: not in one)
  let topPermsSeen = false;
  let topPermsLine = 0;
  const topPermEntries = [];

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (isBlank(raw)) continue;
    const line = stripComment(raw);
    const ind = indentOf(line);
    const body = line.trim();

    if (ind === 0) {
      section = body.replace(/:.*$/, "");
      job = null;
      permIndent = -1;
      if (section === "permissions") {
        topPermsSeen = true;
        topPermsLine = i;
      }
    } else if (section === "jobs" && ind === 2 && /^[\w-]+:\s*$/.test(body)) {
      job = body.slice(0, -1);
      permIndent = -1;
    }

    // permissions blocks
    if (permIndent >= 0 && ind <= permIndent) permIndent = -1;
    if (permIndent >= 0) {
      const m = /^([\w-]+):\s*(\w+)$/.exec(body);
      if (m) {
        const entry = `${m[1]}: ${m[2]}`;
        if (job === null) topPermEntries.push(entry);
        else if (m[2] === "write" && !(ALLOWED_WRITES[name]?.[job] ?? []).includes(entry)) add(i, "write-outside-allowed-job");
      }
    } else if (/^permissions:/.test(body) && ind > 0 && job !== null) {
      permIndent = ind;
      if (/^permissions:\s*write-all/.test(body)) add(i, "write-outside-allowed-job");
    } else if (ind === 0 && section === "permissions") {
      permIndent = 0;
      if (/^permissions:\s*write-all/.test(body)) add(i, "missing-top-permissions");
    }

    if (/\bpull_request_target\b/.test(body)) add(i, "pull-request-target");

    const u = /^(?:-\s+)?uses:\s*(\S+)/.exec(body);
    if (u && !u[1].startsWith("./")) {
      const [action, ref = ""] = u[1].split("@");
      const owner = action.split("/")[0];
      if (!/^[0-9a-f]{40}$/.test(ref)) add(i, "unpinned-uses");
      if (owner !== "actions") add(i, "foreign-action");
      if (action === "actions/checkout" && !stepHas(lines, i, /^persist-credentials:\s*false$/)) add(i, "checkout-persists-credentials");
    }
  }

  if (!topPermsSeen || topPermEntries.length !== 1 || topPermEntries[0] !== "contents: read") {
    add(topPermsSeen ? topPermsLine : 0, "missing-top-permissions");
  }
  return dedupe(out);
}

function dedupe(a) {
  return [...new Set(a)];
}

/** Does the step containing line `at` have a line matching `re`? */
function stepHas(lines, at, re) {
  let start = at;
  while (start > 0 && !/^\s*-\s/.test(lines[start])) start--;
  const dash = indentOf(lines[start]);
  for (let i = start; i < lines.length; i++) {
    if (i > start && !isBlank(lines[i]) && indentOf(lines[i]) <= dash) break;
    if (re.test(stripComment(lines[i]).trim())) return true;
  }
  return false;
}

function main() {
  const dir = process.argv[2] ?? ".github/workflows";
  const violations = [];
  for (const f of readdirSync(dir).filter((n) => /\.ya?ml$/.test(n)).sort()) {
    violations.push(...checkWorkflow(readFileSync(join(dir, f), "utf8"), f));
  }
  for (const v of violations) console.log(v);
  process.exit(violations.length ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
