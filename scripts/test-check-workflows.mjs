// Tests for scripts/check-workflows.mjs (the workflow policy check). Plain Node asserts.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { checkWorkflow } from "./check-workflows.mjs";

const SHA = "0123456789abcdef0123456789abcdef01234567";

const COMPLIANT = `name: x
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@${SHA} # v7.0.1
        with:
          persist-credentials: false
      - run: echo hi
`;

const rules = (text, file = "ci.yml") => checkWorkflow(text, file).map((v) => v.split(": ")[1]);

const tests = {
  workflow_policy_accepts_a_compliant_file() {
    assert.deepEqual(checkWorkflow(COMPLIANT, "ci.yml"), []);
  },
  workflow_policy_rejects_unpinned_uses() {
    const t = COMPLIANT.replace(`actions/checkout@${SHA} # v7.0.1`, "actions/checkout@v4");
    assert.ok(rules(t).includes("unpinned-uses"));
  },
  workflow_policy_rejects_foreign_action() {
    const t = COMPLIANT.replace("actions/checkout", "some/action");
    assert.ok(rules(t).includes("foreign-action"));
  },
  workflow_policy_requires_top_level_read_permissions() {
    assert.ok(rules(COMPLIANT.replace("permissions:\n  contents: read\n", "")).includes("missing-top-permissions"));
    assert.ok(rules(COMPLIANT.replace("contents: read", "contents: write")).includes("missing-top-permissions"));
  },
  workflow_policy_limits_write_permissions() {
    const t = COMPLIANT.replace("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    permissions:\n      contents: write\n");
    assert.ok(rules(t, "release.yml").includes("write-outside-allowed-job"));
    const draft = t.replace("  build:", "  draft:");
    assert.deepEqual(rules(draft, "release.yml").filter((r) => r === "write-outside-allowed-job"), []);
    // a different write in the allowed job, or the same job in another file, is still refused
    assert.ok(rules(draft.replace("contents: write", "issues: write"), "release.yml").includes("write-outside-allowed-job"));
    assert.ok(rules(draft, "ci.yml").includes("write-outside-allowed-job"));
  },
  workflow_policy_rejects_pull_request_target() {
    assert.ok(rules(COMPLIANT.replace("  push:", "  pull_request_target:\n  push:")).includes("pull-request-target"));
  },
  workflow_policy_requires_checkout_without_credentials() {
    const t = COMPLIANT.replace("        with:\n          persist-credentials: false\n", "");
    assert.ok(rules(t).includes("checkout-persists-credentials"));
  },
  workflow_policy_reports_file_and_line() {
    const v = checkWorkflow(COMPLIANT.replace(`@${SHA}`, "@v4"), "ci.yml");
    assert.match(v[0], /^ci\.yml:\d+: unpinned-uses$/);
  },
  workflow_policy_accepts_every_real_workflow() {
    const dir = ".github/workflows";
    for (const f of readdirSync(dir).filter((n) => /\.ya?ml$/.test(n))) {
      assert.deepEqual(checkWorkflow(readFileSync(join(dir, f), "utf8"), f), [], f);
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
