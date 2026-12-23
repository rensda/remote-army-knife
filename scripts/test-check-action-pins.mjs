// Tests for scripts/check-action-pins.mjs (is the pinned SHA the tag in its comment?). Plain Node
// asserts, offline: the output of `git ls-remote` is made up.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkPins, pinProblem, readPins } from "./check-action-pins.mjs";

const SHA = "0123456789abcdef0123456789abcdef01234567";
const TAG_OBJECT = "89abcdef0123456789abcdef0123456789abcdef";
const OTHER = "f".repeat(40);
const PIN = { action: "checkout", sha: SHA, version: "v7.0.1" };
const USES = `      - uses: actions/checkout@${SHA} # v7.0.1\n`;

const run = (text, lsRemote) => checkPins([{ name: "ci.yml", text }], lsRemote);
const never = () => assert.fail("no ls-remote for a line that is no valid pin");

const tests = {
  action_pins_accept_the_commit_of_a_tag() {
    // lightweight tag: the ref is the commit; annotated tag: the peeled ref is the commit
    assert.equal(pinProblem(PIN, `${SHA}\trefs/tags/v7.0.1\n`), null);
    assert.equal(pinProblem(PIN, `${TAG_OBJECT}\trefs/tags/v7.0.1\n${SHA}\trefs/tags/v7.0.1^{}\n`), null);
    assert.equal(pinProblem({ ...PIN, sha: TAG_OBJECT }, `${TAG_OBJECT}\trefs/tags/v7.0.1\n${SHA}\trefs/tags/v7.0.1^{}\n`), null);
    assert.equal(pinProblem(PIN, `${SHA}\trefs/tags/v7.0.1\r\n`), null);
  },
  action_pins_reject_a_sha_that_is_not_the_tag() {
    assert.match(pinProblem(PIN, `${OTHER}\trefs/tags/v7.0.1\n`), new RegExp(`v7\\.0\\.1 is ${OTHER}`));
    // the message names the commit, not the tag object
    assert.match(
      pinProblem(PIN, `${TAG_OBJECT}\trefs/tags/v7.0.1\n${OTHER}\trefs/tags/v7.0.1^{}\n`),
      new RegExp(`v7\\.0\\.1 is ${OTHER}`),
    );
  },
  action_pins_reject_a_missing_tag() {
    for (const output of [
      "",
      "\n",
      `${SHA}\trefs/tags/v7.0.10\n`,
      `${SHA}\trefs/heads/v7.0.1\n`,
      // ls-remote matches the end of a ref name
      `${SHA}\trefs/heads/refs/tags/v7.0.1\n`,
      `${SHA}\trefs/tags/v7.0.1^{}\n`,
    ]) {
      assert.match(pinProblem(PIN, output), /no tag v7\.0\.1/, JSON.stringify(output));
    }
  },
  action_pins_are_read_from_every_uses_line() {
    const text = [
      "    steps:",
      `      - uses: actions/checkout@${SHA} # v7.0.1`,
      "      - name: x",
      `        uses: actions/cache/restore@${OTHER} # v6.1.0 (restore only)`,
      `      # - uses: actions/old@v1`,
      `    uses: actions/reusable/.github/workflows/x.yml@${SHA} #v1.0.0`,
    ].join("\r\n");
    assert.deepEqual(readPins(text, "ci.yml"), {
      pins: [
        { where: "ci.yml:2", action: "checkout", sha: SHA, version: "v7.0.1" },
        { where: "ci.yml:4", action: "cache", sha: OTHER, version: "v6.1.0" },
        { where: "ci.yml:6", action: "reusable", sha: SHA, version: "v1.0.0" },
      ],
      problems: [],
    });
  },
  action_pins_report_a_uses_line_they_cannot_check() {
    for (const uses of [
      "actions/checkout@v7",
      `actions/checkout@${SHA}`,
      `actions/checkout@${SHA} # pinned`,
      `actions/checkout@${SHA} # v7`, // the tag of a major version moves
      `actions/checkout@${SHA} # v7.0.1-x`,
      `actions/checkout@${SHA} # v7.0.1^{}`,
      `actions/checkout@${SHA} # v7.0.*`,
      `actions/checkout@${SHA},x # v7.0.1`,
      `actions/checkout@${SHA.toUpperCase()} # v7.0.1`,
      `actions/@${SHA} # v7.0.1`,
      `actions/..@${SHA} # v7.0.1`,
      `actions/../evil/x@${SHA} # v7.0.1`,
      `actions/a%2fb@${SHA} # v7.0.1`,
      `actions/a?b@${SHA} # v7.0.1`,
      `evil/checkout@${SHA} # v7.0.1`,
      `"actions/checkout@${SHA}" # v7.0.1`,
      "./.github/actions/x",
      "docker://alpine:3",
      "",
    ]) {
      const r = run(`      - uses: ${uses}\n`, never);
      assert.equal(r.problems.length, 2, uses);
      assert.match(r.problems[0], /^ci\.yml:1: /, uses);
      assert.match(r.problems[1], /no pinned action found/, uses);
    }
    for (const line of [`- {uses: actions/checkout@${SHA}} # v7.0.1`, `- "uses": actions/checkout@${SHA} # v7.0.1`, "- Uses: x"]) {
      assert.match(run(`      ${line}\n`, never).problems[0], /^ci\.yml:1: /, line);
    }
  },
  action_pins_ask_once_per_action_sha_and_version() {
    const asked = [];
    const lsRemote = (action, version) => {
      asked.push(`${action} ${version}`);
      return `${SHA}\trefs/tags/${version}\n`;
    };
    const other = USES.replace(SHA, OTHER);
    const r = run(USES + USES + other + USES.replace("v7.0.1", "v7.0.0") + USES.replace("checkout", "cache"), lsRemote);
    assert.deepEqual(asked, ["checkout v7.0.1", "checkout v7.0.1", "checkout v7.0.0", "cache v7.0.1"]);
    assert.equal(r.passed.length, 3);
    assert.equal(r.problems.length, 1);
    assert.match(r.problems[0], /^ci\.yml:3: actions\/checkout: /);
  },
  action_pins_fail_when_ls_remote_fails() {
    const r = run(USES, () => {
      throw Object.assign(new Error("Command failed"), { stderr: "fatal: unable to access\n" });
    });
    assert.deepEqual(r.passed, []);
    assert.deepEqual(r.problems, ["ci.yml:1: actions/checkout: git ls-remote failed: fatal: unable to access"]);
    const timeout = run(USES, () => {
      throw new Error("spawnSync git ETIMEDOUT");
    });
    assert.match(timeout.problems[0], /ETIMEDOUT/);
  },
  action_pins_fail_without_any_pin() {
    assert.match(run("name: x\n", never).problems[0], /no pinned action found/);
    assert.match(checkPins([], never).problems[0], /no pinned action found/);
    const dir = mkdtempSync(join(tmpdir(), "rak-pins-"));
    try {
      const cli = (path) => spawnSync(process.execPath, ["scripts/check-action-pins.mjs", path], { encoding: "utf8" });
      assert.equal(cli(join(dir, "missing")).status, 1);
      assert.equal(cli(dir).status, 1);
      writeFileSync(join(dir, "x.yml"), "name: x\n");
      const r = cli(dir);
      assert.equal(r.status, 1);
      assert.match(r.stdout, /no pinned action found/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
  action_pins_can_read_every_real_workflow() {
    const dir = ".github/workflows";
    for (const f of readdirSync(dir).filter((n) => /\.ya?ml$/.test(n))) {
      const { pins, problems } = readPins(readFileSync(join(dir, f), "utf8"), f);
      assert.deepEqual(problems, [], f);
      assert.ok(pins.length > 0, f);
    }
  },
};

let failed = 0;
for (const [name, fn] of Object.entries(tests)) {
  try {
    fn();
    console.log(`ok   ${name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL ${name}\n${e.message}`);
  }
}
process.exit(failed ? 1 : 0);
