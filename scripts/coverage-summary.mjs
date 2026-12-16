// Markdown summary of the coverage reports, for $GITHUB_STEP_SUMMARY (coverage.yml).
// Usage: node scripts/coverage-summary.mjs <llvm-cov summary.json> <vitest coverage-summary.json>
// Reads `cargo llvm-cov report --json --summary-only` and Vitest's `json-summary` reporter.
// Report only: a missing or unreadable report is a line in the summary, never an exit code.
// The step outcomes come from RUST_TESTS and VITEST (success, failure, ...), when set.
import { readFileSync } from "node:fs";
import { relative, sep } from "node:path";
import { pathToFileURL } from "node:url";

const pct = (covered, total) => (total ? `${((100 * covered) / total).toFixed(1)} %` : "-");
const cell = (covered, total) => `${pct(covered, total)} (${covered}/${total})`;

/** Area of a Rust source file: the crate, and for the app the module under src/. */
export function rustArea(file, root = process.cwd()) {
  const parts = relative(root, file).split(sep).join("/").split("/");
  if (parts[0] === "src-tauri" && parts[1] === "src") {
    return parts.length > 3 ? `src-tauri/src/${parts[2]}` : "src-tauri/src (top level)";
  }
  if (parts[0] === "crates" || parts[0] === "tools") return `${parts[0]}/${parts[1]}`;
  return parts.slice(0, 2).join("/");
}

/** Area of a UI source file: the folder under src/. */
export function uiArea(file, root = process.cwd()) {
  const parts = relative(root, file).split(sep).join("/").split("/");
  if (parts[0] !== "src") return parts[0];
  return parts.length > 2 ? `src/${parts[1]}` : "src (top level)";
}

/** @returns {string[]} markdown lines */
export function rustSummary(json, root = process.cwd()) {
  const data = json?.data?.[0];
  if (!data?.totals) return ["No Rust coverage data."];
  const t = data.totals;
  const areas = new Map();
  for (const f of data.files ?? []) {
    const a = rustArea(f.filename, root);
    const s = areas.get(a) ?? { lc: 0, lt: 0, fc: 0, ft: 0 };
    s.lc += f.summary.lines.covered;
    s.lt += f.summary.lines.count;
    s.fc += f.summary.functions.covered;
    s.ft += f.summary.functions.count;
    areas.set(a, s);
  }
  const lines = [
    `**Total:** lines ${cell(t.lines.covered, t.lines.count)}, functions ${cell(t.functions.covered, t.functions.count)}, regions ${cell(t.regions.covered, t.regions.count)}`,
    "",
    "| Area | Lines | Functions |",
    "|------|------:|----------:|",
  ];
  for (const [a, s] of [...areas].sort(([x], [y]) => x.localeCompare(y))) {
    lines.push(`| \`${a}\` | ${cell(s.lc, s.lt)} | ${cell(s.fc, s.ft)} |`);
  }
  return lines;
}

/** @returns {string[]} markdown lines */
export function vitestSummary(json, root = process.cwd()) {
  const t = json?.total;
  if (!t?.lines) return ["No Vitest coverage data."];
  const areas = new Map();
  for (const [file, s] of Object.entries(json)) {
    if (file === "total") continue;
    const a = uiArea(file, root);
    const acc = areas.get(a) ?? { lc: 0, lt: 0, bc: 0, bt: 0 };
    acc.lc += s.lines.covered;
    acc.lt += s.lines.total;
    acc.bc += s.branches.covered;
    acc.bt += s.branches.total;
    areas.set(a, acc);
  }
  const lines = [
    `**Total:** lines ${cell(t.lines.covered, t.lines.total)}, statements ${cell(t.statements.covered, t.statements.total)}, functions ${cell(t.functions.covered, t.functions.total)}, branches ${cell(t.branches.covered, t.branches.total)}`,
    "",
    "| Area | Lines | Branches |",
    "|------|------:|---------:|",
  ];
  for (const [a, s] of [...areas].sort(([x], [y]) => x.localeCompare(y))) {
    lines.push(`| \`${a}\` | ${cell(s.lc, s.lt)} | ${cell(s.bc, s.bt)} |`);
  }
  return lines;
}

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return null;
  }
}

function outcome(name) {
  const v = process.env[name];
  return /^[a-z]+$/.test(v ?? "") ? v : "unknown";
}

function main() {
  const [rustPath, vitestPath] = process.argv.slice(2);
  const out = ["## Coverage (report only, no threshold)", ""];
  out.push(`### Rust (cargo-llvm-cov) - tests: ${outcome("RUST_TESTS")}`, "");
  out.push(...rustSummary(rustPath ? readJson(rustPath) : null), "");
  out.push(`### UI (Vitest, V8) - tests: ${outcome("VITEST")}`, "");
  out.push(...vitestSummary(vitestPath ? readJson(vitestPath) : null), "");
  out.push("Full reports (HTML, lcov): the `coverage` artifact of this run.");
  console.log(out.join("\n"));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
