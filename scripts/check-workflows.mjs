// Workflow policy check (plan 15, and docs/superpowers/specs/2026-12-23-release-without-pc-design.md
// for the job that holds the update signing key). Line-based reader, no YAML dependency.
// Fails closed: a form the reader does not fully understand is reported, not skipped.
// Usage: node scripts/check-workflows.mjs [dir]   (default .github/workflows)
// Prints one line per violation `<file>:<line>: <rule>` and exits 1 if there is any
// (also when the directory holds no workflow file).
import { readdirSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";

/** Per file: job -> permission entries (`name: write`) that job may have. */
const ALLOWED_WRITES = {
  "release.yml": {
    draft: ["contents: write"],
    "attest-windows": ["id-token: write", "attestations: write"],
    "attest-windows-arm64": ["id-token: write", "attestations: write"],
    "attest-macos": ["id-token: write", "attestations: write"],
    "attest-linux": ["id-token: write", "attestations: write"],
    "request-approval": ["actions: write"],
  },
  "release-tag.yml": {
    tag: ["contents: write", "actions: write"],
  },
  // contents: write also to see the draft
  "release-publish.yml": {
    check: ["contents: write"],
    sign: ["contents: write"],
    publish: ["contents: write"],
  },
  "audit.yml": {
    report: ["issues: write"],
  },
};

const indentOf = (l) => l.length - l.trimStart().length;
const isBlank = (l) => l.trim() === "" || l.trim().startsWith("#");
const stripComment = (l) => l.replace(/\s+#.*$/, "").trimEnd();
/** `actions/<repo>[/<folder>...]@<SHA>`; no segment of the path is empty, `.` or `..`. */
const PIN = /^actions(?:\/(?!\.{1,2}[/@])[\w.-]+)+@[0-9a-f]{40}$/;
/** `<os>-<version>`, optionally with a suffix (`ubuntu-26.04`, `windows-11-arm`), never `-latest`. */
const RUNNER_LABEL = /^(?!.*-latest)[a-z]+-\d[\w.-]*$/;

/** @returns {string[]} violations as `<file>:<line>: <rule>` */
export function checkWorkflow(text, file) {
  // Only printable ASCII and LF (CR only directly before LF): anything else could be a line
  // break or invisible character for another YAML reader, so a key could hide behind it.
  const badChars = new Set();
  let lineNo = 0;
  for (let k = 0; k < text.length; k++) {
    const c = text.charCodeAt(k);
    if (c === 10) lineNo++;
    else if (c === 13 && text.charCodeAt(k + 1) === 10) continue;
    else if (c < 0x20 || c > 0x7e) badChars.add(lineNo);
  }
  if (badChars.size) return [...badChars].map((n) => `${file}:${n + 1}: unsupported-format`);

  const lines = text.split(/\r?\n/);
  const name = basename(file);
  const out = [];
  const add = (i, rule) => out.push(`${file}:${i + 1}: ${rule}`);

  // Global grammar first: a file the reader cannot fully understand gets no further checks.
  const grammar = grammarViolations(lines).map(([i, rule]) => `${file}:${i + 1}: ${rule}`);
  if (grammar.length) return grammar;
  const keys = readKeys(lines);

  let section = ""; // current top-level key
  let triggerIndent = -1; // indent of the trigger names under `on:`
  let job = null; // current job id under `jobs:`
  let firstJobLine = true;
  let jobKeyIndent = -1; // indent of the keys directly under the current job id
  let permIndent = -1; // indent of the `permissions:` key being read (-1: not in one)
  let permTop = false; // the block being read is the top-level one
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
      triggerIndent = -1;
      job = null;
      permIndent = -1;
      firstJobLine = true;
      if (section === "permissions") {
        topPermsSeen = true;
        topPermsLine = i;
      }
    } else if (section === "jobs") {
      if (ind <= 2 || firstJobLine) {
        // every job id sits at indent 2 as a plain, unquoted `id:` line
        if (ind !== 2 || !/^[\w-]+:\s*$/.test(body)) {
          add(i, "unsupported-format");
          job = null;
        } else {
          job = body.slice(0, -1);
        }
        firstJobLine = false;
        permIndent = -1;
        jobKeyIndent = -1;
      } else if (jobKeyIndent < 0) {
        jobKeyIndent = ind;
      }
    }

    // permissions blocks
    if (permIndent >= 0 && ind <= permIndent) permIndent = -1;
    if (permIndent >= 0) {
      const m = /^([\w-]+):\s*(read|write|none)$/.exec(body);
      if (!m) {
        add(i, "unsupported-format");
      } else if (permTop) {
        topPermEntries.push(`${m[1]}: ${m[2]}`);
      } else if (m[2] === "write" && !(ALLOWED_WRITES[name]?.[job] ?? []).includes(`${m[1]}: ${m[2]}`)) {
        add(i, "write-outside-allowed-job");
      }
    } else if (/^permissions:/.test(body)) {
      const inline = body.slice("permissions:".length).trim();
      if (ind === 0) {
        if (inline) add(i, "missing-top-permissions");
        else {
          permIndent = 0;
          permTop = true;
        }
      } else if (inline) {
        add(i, "write-outside-allowed-job");
      } else {
        permIndent = ind;
        permTop = false;
      }
    }

    if (/\bpull_request_target\b/.test(body)) add(i, "pull-request-target");
    // Triggers are an allowlist of the events the workflows use. Others (issue_comment,
    // workflow_run, issues, release, repository_dispatch ...) can start runs on events or input
    // from outside the repository; adding one is a deliberate change to ALLOWED_TRIGGERS.
    if (section === "on" && ind > 0) {
      if (triggerIndent < 0) triggerIndent = ind;
      if (ind < triggerIndent) add(i, "unsupported-format");
      else if (ind === triggerIndent) {
        // as a key (`push:`) or as a list item (`- push`); a quoted name is refused too
        const trigger = body.replace(/^- +/, "").replace(/:.*$/, "");
        if (trigger !== "pull_request_target" && !ALLOWED_TRIGGERS.has(trigger)) add(i, "trigger-not-allowed");
      }
    }

    // A job container or service image is pulled by tag at run time, outside the pinned
    // runner image and the SHA-pinned actions.
    if (section === "jobs" && ind === jobKeyIndent && /^(container|services):/.test(body)) add(i, "job-container");

    // With `secrets: inherit` a called workflow gets every secret of the caller; pass the ones it
    // needs by name. Any value on the line is refused, `inherit` can be quoted or a block scalar.
    if (keys[i]?.key === "secrets" && keys[i].value) add(i, "secrets-inherit");

    // All inputs from one expression (`with: ${{ fromJSON(...) }}`): no rule sees their names.
    if (keys[i]?.key === "with" && keys[i].value) add(i, "unsupported-format");

    // Runner images are pinned to a fixed label; `-latest` moves to a new OS without notice
    // in the workflow (how to bump: the comment in .github/dependabot.yml). The label is
    // written out on the `runs-on:` line: an expression, a list, a map, a block scalar or a
    // quoted value could bring in `-latest` from where this line-based check does not see it.
    if (section === "jobs" && ind === jobKeyIndent && /^runs-on:/.test(body)) {
      if (!RUNNER_LABEL.test(body.slice("runs-on:".length).trim())) add(i, "unpinned-runner");
    }

    // `uses:` anywhere on the line (block, after `- `, or flow style)
    const u = /\buses:\s*(["']?)([^\s"',}]*)/.exec(body);
    if (u) {
      const value = u[2];
      const flow = /[{[]/.test(body.slice(0, u.index));
      // text after the value belongs to it (`@<SHA>,x` is a branch or tag name)
      const rest = body.slice(u.index + u[0].length);
      if (u[1] || flow || rest) add(i, "unsupported-format");
      if (value.startsWith("./") || value.startsWith("docker:")) {
        add(i, "local-action");
      } else {
        const [action, ref = ""] = value.split("@");
        if (!/^[0-9a-f]{40}$/.test(ref)) add(i, "unpinned-uses");
        if (action.split("/")[0] !== "actions") add(i, "foreign-action");
        else if (/^[0-9a-f]{40}$/.test(ref) && !PIN.test(value)) add(i, "unsupported-format");
        if (PIN.test(value) && !/#\s*v\d/.test(raw.slice(raw.indexOf("uses:")))) add(i, "missing-version-comment");
      }
      // GitHub ignores the case of a repository name
      if (/^actions\/checkout[/@]/i.test(value) && inputOf(keys, i, "persist-credentials") !== "false") {
        add(i, "checkout-persists-credentials");
      }
      // A cache holds files of another run, and what a release run builds is attested and signed.
      // setup-node also caches without being asked when package.json names a package manager.
      if (/^release.*\.ya?ml$/i.test(name)) {
        const cache = inputOf(keys, i, "cache") ?? "false";
        const nodeCache = /^actions\/setup-node[/@]/i.test(value) ? inputOf(keys, i, "package-manager-cache") : "false";
        if (/^actions\/cache[/@]/i.test(value) || cache !== "false" || nodeCache !== "false") add(i, "cache-in-release");
      }
    }
  }

  for (const i of expressionsInScripts(lines, keys)) add(i, "expression-in-script");
  for (const [i, rule] of signJobViolations(lines, keys, name)) add(i, rule);

  if (!topPermsSeen || topPermEntries.length !== 1 || topPermEntries[0] !== "contents: read") {
    add(topPermsSeen ? topPermsLine : 0, "missing-top-permissions");
  }
  return [...new Set(out)];
}

/** The only events a workflow may run on (`on:` keys or list items). */
const ALLOWED_TRIGGERS = new Set(["push", "pull_request", "workflow_dispatch", "schedule"]);

/**
 * What the reader knows about each line of a file that passed `grammarViolations`:
 * `{ col, item, key, value }` for a key line (`col`: column of the key, `item`: it starts a list
 * item, `value`: without its comment), `{ scalarOf }` with the key for a line in the body of a
 * block scalar, null for any other line (blank, comment, plain list item).
 */
function readKeys(lines) {
  let scalar = null; // the key line of the block scalar being read
  return lines.map((raw) => {
    if (raw.trim() === "") return null;
    if (scalar && indentOf(raw) > scalar.col) return { scalarOf: scalar.key };
    scalar = null;
    const m = isBlank(raw) ? null : KEY_LINE.exec(stripComment(raw));
    if (!m) return null;
    const line = { col: m[1].length + (m[2] ? 2 : 0), item: Boolean(m[2]), key: m[3], value: (m[4] ?? "").trim() };
    if (BLOCK_SCALAR.test(line.value)) scalar = line;
    return line;
  });
}

/** Keys whose value is run as a command: `shell:` (also under `defaults: run:`) is a command line. */
const SCRIPT_KEYS = new Set(["run", "script", "shell"]);

/**
 * Lines where a `${{ }}` expression is part of a `run:`, `script:` or `shell:` value (inline or in
 * a block scalar, shell comments included: the runner expands it before the shell sees it).
 * An expression there is pasted into the script text, so a branch name or PR title could
 * inject commands; pass the value through `env:` instead.
 * @returns {number[]} indexes of offending lines
 */
function expressionsInScripts(lines, keys) {
  // the raw line, not the comment-stripped value: ` #` inside a quoted value is no comment
  return [...lines.keys()].filter((i) => SCRIPT_KEYS.has(keys[i]?.scalarOf ?? keys[i]?.key) && lines[i].includes("${{"));
}

/**
 * The update signing key is a secret of the environment `release-signing`, which gives it out only
 * after the maintainer's approval. One job may read secrets: `sign` in release-publish.yml. It has
 * `environment: release-signing` directly under the job (without it, GitHub asks nobody) and no
 * `uses:`, so no action runs next to the key. It needs job `check` and has no `if:` of its own,
 * so it is never offered for approval after a failed check; `continue-on-error` is refused in the
 * whole file, because it would hide that failure.
 * Anywhere else a line with the word `secrets` is refused, in any case and any expression
 * (`toJSON(Secrets)`), in the body of a block scalar, and also as plain text: `if:` needs no
 * `${{ }}`, and an expression can span lines, also as `\n` in a double-quoted value. Not read: comment lines, the key of the line
 * (`secrets:`, see `secrets-inherit`) and scripts, where every expression is refused already.
 * @returns {[number, string][]} indexes of offending lines with their rule
 */
function signJobViolations(lines, keys, file) {
  const bad = [];
  let section = "";
  let job = "";
  let signLine = -1;
  let signCol = -1; // column of the keys directly under job sign
  let gated = false;
  let checked = false;
  lines.forEach((raw, i) => {
    const k = keys[i];
    if (k?.col === 0) [section, job] = [k.key, ""];
    else if (k?.col === 2 && section === "jobs") job = k.key;

    if (file === "release-publish.yml" && k?.key === "continue-on-error") bad.push([i, "continue-on-error-in-release"]);
    if (file === "release-publish.yml" && job === "sign") {
      if (signLine < 0) signLine = i;
      else if (signCol < 0 && k) signCol = k.col;
      if (k?.key === "uses") bad.push([i, "action-in-sign-job"]);
      if (k?.col === signCol && k.key === "environment" && k.value === "release-signing") gated = true;
      if (k?.col === signCol && k.key === "needs" && lines[i + 1]?.trim() === "- check") checked = true;
      if (k?.col === signCol && k.key === "if") bad.push([i, "condition-on-sign-job"]);
      return;
    }
    const comment = !k && raw.trim().startsWith("#");
    const script = SCRIPT_KEYS.has(k?.scalarOf ?? k?.key);
    // the raw line, not the comment-stripped value: ` #` inside a quoted value is no comment
    const text = k?.key ? raw.slice(k.col + k.key.length) : raw;
    if (!comment && !script && /\bsecrets\b/i.test(text.replaceAll("\\n", " "))) bad.push([i, "secrets-outside-sign-job"]);
  });
  if (signLine >= 0 && !gated) bad.push([signLine, "sign-without-environment"]);
  if (signLine >= 0 && !checked) bad.push([signLine, "sign-without-check"]);
  return bad;
}

const TOP_LEVEL_KEYS = new Set(["name", "on", "permissions", "env", "concurrency", "jobs"]);
const INLINE_TOP_LEVEL = new Set(["name"]);
const KEY_LINE = /^( *)(- )?([A-Za-z0-9_.-]+):( .*)?$/;
const BLOCK_SCALAR = /^[|>][+-]?[0-9]?[+-]?$/;
/** Start of a value that is no plain or quoted text: flow, anchor, alias, tag, nested list, explicit key. */
const INDICATOR = /^(?:[{[&*!|>%@`]|[?-](?:\s|$))/;

/**
 * Strict grammar: every line is a plain `key: value`, a plain list item, a blank/comment line or
 * the body of a block scalar. Quoted or spaced keys, flow values (`{` `[`), anchors, aliases,
 * tags, merge keys, explicit keys (`? `), nested lists (`- - `), documents, tabs and unknown
 * top-level keys are rejected, and so is a key that occurs twice in its map (`duplicate-key`).
 * Input names under `with:` are lower case: the runner ignores their case, the rules do not.
 * A value spans exactly one line unless it is a block scalar (`|`, `>`): a quoted value closes
 * on its own line (`multi-line-quoted-value`), and the line after an inline value, comment lines
 * included, is not indented deeper than its key (`multi-line-plain-value`). Otherwise the
 * line-based rules would read the rest of a multi-line scalar as keys, list items or comments.
 * A double-quoted value has no escapes but `\"`, `\\` and `\n` (`escape-in-quoted-value`): the
 * rules read the raw text and would not see the `${{` in `"$\x7b{"`.
 * @returns {[number, string][]} indexes of offending lines with their rule
 */
function grammarViolations(lines) {
  const bad = [];
  const fail = (i, rule = "unsupported-format") => bad.push([i, rule]);
  let scalarCol = -1; // inside a block scalar: lines indented deeper than this are its body
  let valueCol = -1; // after an inline value: the next line must not be indented deeper than this
  const maps = []; // the maps around the current line, outermost first: { col, names, last, inputs }
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (raw.includes("\t")) {
      fail(i);
      continue;
    }
    if (raw.trim() === "") continue;
    if (scalarCol >= 0) {
      if (indentOf(raw) > scalarCol) continue;
      scalarCol = -1;
    }
    if (valueCol >= 0 && indentOf(raw) > valueCol) fail(i, "multi-line-plain-value");
    valueCol = -1;
    if (raw.trim().startsWith("#")) continue;
    const line = stripComment(raw);
    const m = KEY_LINE.exec(line);
    if (m) {
      const col = m[1].length + (m[2] ? 2 : 0);
      const value = (m[4] ?? "").trim();
      while (maps.length && maps.at(-1).col > m[1].length) maps.pop();
      const parent = maps.at(-1);
      if (m[2] || parent?.col !== col) maps.push({ col, names: new Set(), last: "", inputs: parent?.last === "with" });
      const map = maps.at(-1);
      const name = m[3].toLowerCase(); // GitHub compares keys without case when it looks for duplicates
      if (map.names.has(name)) fail(i, "duplicate-key");
      if (map.inputs && name !== m[3]) fail(i);
      map.names.add(name);
      map.last = m[3];
      if (m[1] === "" && (m[2] || !TOP_LEVEL_KEYS.has(m[3]) || (value && !INLINE_TOP_LEVEL.has(m[3])))) fail(i);
      else if (BLOCK_SCALAR.test(value)) scalarCol = col;
      else if (INDICATOR.test(value)) fail(i);
      else if (value) {
        // the raw line, not the comment-stripped one: ` #` inside a quoted value is no comment
        const rule = quotedValueViolation(raw.slice(col + m[3].length + 1));
        if (rule) fail(i, rule);
        else valueCol = col;
      }
      continue;
    }
    // plain list item: `- scalar`
    const item = /^( *)- +(\S.*)$/.exec(line);
    if (item && item[1].length > 0) {
      const rest = item[2];
      const rule = quotedValueViolation(raw.slice(item[1].length + 1));
      if (INDICATOR.test(rest) || /^(["'])(?:(?!\1).)*\1\s*:/.test(rest) || /:(\s|$)/.test(rest)) fail(i);
      else if (rule) fail(i, rule);
      else valueCol = item[1].length;
      continue;
    }
    fail(i);
  }
  return bad;
}

/**
 * A value that starts with a quote must close with the same quote on the same line, followed
 * by nothing but spaces or a ` #` comment. Escapes: `\"`, `\\` and `\n` in double quotes, `''` in
 * single quotes. Unquoted values pass.
 * @returns {string | null} the violated rule
 */
function quotedValueViolation(text) {
  const v = text.trim();
  const q = v[0];
  if (q !== '"' && q !== "'") return null;
  for (let k = 1; k < v.length; k++) {
    if (q === '"' && v[k] === "\\") {
      k++;
      if (k < v.length && !'"\\n'.includes(v[k])) return "escape-in-quoted-value";
    } else if (v[k] === q && q === "'" && v[k + 1] === "'") k++;
    else if (v[k] === q) return /^(\s+#.*)?$/.test(v.slice(k + 1)) ? null : "multi-line-quoted-value";
  }
  return "multi-line-quoted-value";
}

/**
 * The value of the input `name`, directly under the `with:` of the step whose `uses:` is on line
 * `at`. Lines in the body of a block scalar (`sparse-checkout: |`) are text, not inputs.
 * @returns {string | undefined} undefined when the step does not set it
 */
function inputOf(keys, at, name) {
  if (keys[at]?.key !== "uses") return undefined;
  const { col } = keys[at];
  let start = at; // the `- ` line of the step
  while (!(keys[start]?.item && keys[start].col === col)) {
    if (start === 0 || keys[start]?.col < col) return undefined;
    start--;
  }
  let inWith = false;
  let optionCol = -1; // indent of the first key under `with:`
  for (let i = start; i < keys.length; i++) {
    const k = keys[i];
    if (!k || k.scalarOf) continue;
    if (k.col < col || (k.col === col && k.item && i > start)) break; // the next step
    if (k.col === col) {
      inWith = k.key === "with";
      optionCol = -1;
    } else if (inWith) {
      if (k.item) inWith = false; // a list, not a map
      if (optionCol < 0) optionCol = k.col;
      if (inWith && k.col === optionCol && k.key === name) return k.value;
    }
  }
  return undefined;
}

function main() {
  const dir = process.argv[2] ?? ".github/workflows";
  let files = [];
  try {
    files = readdirSync(dir)
      .filter((n) => /\.ya?ml$/.test(n))
      .sort();
  } catch (e) {
    console.log(`${dir}: cannot read directory (${e.code ?? e.message})`);
    process.exit(1);
  }
  if (files.length === 0) {
    console.log(`${dir}: no workflow files found`);
    process.exit(1);
  }
  const violations = [];
  for (const f of files) violations.push(...checkWorkflow(readFileSync(join(dir, f), "utf8"), f));
  for (const v of violations) console.log(v);
  process.exit(violations.length ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
