// Tests for scripts/check-workflows.mjs (the workflow policy check). Plain Node asserts.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkWorkflow } from "./check-workflows.mjs";

const SHA = "0123456789abcdef0123456789abcdef01234567";

const COMPLIANT = `name: x
on:
  push:
    branches:
      - main
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-26.04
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
    const t = COMPLIANT.replace("    runs-on: ubuntu-26.04\n", "    runs-on: ubuntu-26.04\n    permissions:\n      contents: write\n");
    assert.ok(rules(t, "release.yml").includes("write-outside-allowed-job"));
    const draft = t.replace("  build:", "  draft:");
    assert.deepEqual(
      rules(draft, "release.yml").filter((r) => r === "write-outside-allowed-job"),
      [],
    );
    // a different write in the allowed job, or the same job in another file, is still refused
    assert.ok(rules(draft.replace("contents: write", "issues: write"), "release.yml").includes("write-outside-allowed-job"));
    assert.ok(rules(draft, "ci.yml").includes("write-outside-allowed-job"));
  },
  workflow_policy_allows_attest_windows_arm64_writes() {
    const attest = COMPLIANT.replace(
      "    runs-on: ubuntu-26.04\n",
      "    runs-on: ubuntu-26.04\n    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n",
    ).replace("  build:", "  attest-windows-arm64:");
    assert.deepEqual(rules(attest, "release.yml"), []);
    // same job name in another file, or a different write, stays refused
    assert.ok(rules(attest, "ci.yml").includes("write-outside-allowed-job"));
    assert.ok(rules(attest.replace("attestations: write", "contents: write"), "release.yml").includes("write-outside-allowed-job"));
  },
  workflow_policy_allows_attest_linux_writes() {
    const attest = COMPLIANT.replace(
      "    runs-on: ubuntu-26.04\n",
      "    runs-on: ubuntu-26.04\n    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n",
    ).replace("  build:", "  attest-linux:");
    assert.deepEqual(rules(attest, "release.yml"), []);
    assert.ok(rules(attest, "ci.yml").includes("write-outside-allowed-job"));
    // the build job itself never gets an OIDC token
    assert.ok(rules(attest.replace("attest-linux:", "build-linux:"), "release.yml").includes("write-outside-allowed-job"));
  },
  workflow_policy_rejects_latest_runner_images() {
    for (const label of ["ubuntu-latest", "windows-latest", "macos-latest", "macos-latest-large"]) {
      assert.ok(rules(COMPLIANT.replace("runs-on: ubuntu-26.04", `runs-on: ${label}`)).includes("unpinned-runner"), label);
      assert.ok(rules(COMPLIANT.replace("runs-on: ubuntu-26.04", `runs-on: ${label} # comment`)).includes("unpinned-runner"), label);
    }
    for (const label of ["ubuntu-26.04", "windows-2025", "macos-26", "windows-11-arm"]) {
      assert.deepEqual(rules(COMPLIANT.replace("runs-on: ubuntu-26.04", `runs-on: ${label}`)), [], label);
    }
  },
  workflow_policy_requires_one_inline_runner_label() {
    const withRunner = (runsOn) => COMPLIANT.replace("    runs-on: ubuntu-26.04\n", `${runsOn}\n`);
    const bad = (runsOn, rule = "unpinned-runner") => assert.deepEqual(rules(withRunner(runsOn)), [rule], runsOn);
    // the label comes from somewhere else in the file or from an input
    bad("    strategy:\n      matrix:\n        os:\n          - ubuntu-latest\n    runs-on: ${{ matrix.os }}");
    bad("    runs-on: ubuntu-${{ inputs.version }}");
    // the label is on a following line
    bad("    runs-on:\n      - ubuntu-latest");
    bad("    runs-on:\n      labels: ubuntu-latest");
    bad("    runs-on:\n      group: some-group\n      labels:\n        - ubuntu-latest");
    bad("    runs-on: >-\n      ubuntu-latest");
    bad("    runs-on:");
    // inline lists and maps are refused by the grammar
    bad("    runs-on: [ubuntu-latest]", "unsupported-format");
    bad("    runs-on: { labels: ubuntu-latest }", "unsupported-format");
    // quotes can hide the label behind an escape; GitHub ignores the case of a label
    bad('    runs-on: "ubuntu-\\x6catest"');
    bad("    runs-on: 'ubuntu-26.04'");
    bad("    runs-on: Ubuntu-Latest");
    // labels without an OS version
    bad("    runs-on: ubuntu-slim");
    bad("    runs-on: self-hosted");
    bad("    runs-on: ubuntu-26.04-latest");
    // a step input called `runs-on` is no runner label
    const input = COMPLIANT.replace(
      "          persist-credentials: false\n",
      "          persist-credentials: false\n          runs-on: x\n",
    );
    assert.deepEqual(rules(input), []);
  },
  workflow_policy_rejects_pull_request_target() {
    assert.ok(rules(COMPLIANT.replace("  push:", "  pull_request_target:\n  push:")).includes("pull-request-target"));
  },
  workflow_policy_allows_only_listed_triggers() {
    const list = (...triggers) => COMPLIANT.replace("  push:\n    branches:\n      - main\n", triggers.map((t) => `  - ${t}\n`).join(""));
    for (const trigger of [
      "issues",
      "issue_comment",
      "workflow_run",
      "pull_request_review",
      "pull_request_review_comment",
      "discussion",
      "discussion_comment",
      "watch",
      "fork",
      "label",
      "status",
      "check_run",
      "check_suite",
      "deployment_status",
      "release",
      "repository_dispatch",
      "merge_group",
    ]) {
      assert.deepEqual(rules(COMPLIANT.replace("  push:", `  ${trigger}:\n  push:`)), ["trigger-not-allowed"], trigger);
      // the list form of `on:` (`on:` followed by `- push`, `- issues`)
      assert.deepEqual(rules(list("push", trigger)), ["trigger-not-allowed"], `${trigger} (list)`);
    }
    // the scalar and flow forms of `on:` are refused by the grammar
    assert.ok(rules(COMPLIANT.replace("on:\n  push:\n    branches:\n      - main\n", "on: issues\n")).includes("unsupported-format"));
    assert.ok(
      rules(COMPLIANT.replace("on:\n  push:\n    branches:\n      - main\n", "on: [push, issues]\n")).includes("unsupported-format"),
    );
    // a quoted trigger name or one that sits outside the trigger column is refused too
    assert.ok(rules(list('"push"')).includes("trigger-not-allowed"));
    assert.ok(rules(COMPLIANT.replace("on:\n  push:", "on:\n    push:\n  issues:")).includes("unsupported-format"));
    // pull_request_target keeps its own rule
    assert.deepEqual(rules(COMPLIANT.replace("  push:", "  pull_request_target:\n  push:")), ["pull-request-target"]);
    for (const ok of ["pull_request", "workflow_dispatch", "schedule"]) {
      assert.deepEqual(rules(COMPLIANT.replace("  push:", `  ${ok}:\n  push:`)), [], ok);
      assert.deepEqual(rules(list("push", ok)), [], `${ok} (list)`);
    }
    // keys below a trigger and a job or step that merely has a trigger's name are fine
    assert.deepEqual(rules(COMPLIANT.replace("      - main\n", "      - main\n    tags:\n      - issues\n")), []);
    assert.deepEqual(rules(COMPLIANT.replace("  build:", "  issue_comment:")), []);
  },
  workflow_policy_rejects_expressions_in_scripts() {
    const inline = COMPLIANT.replace("- run: echo hi", '- run: echo "${{ github.head_ref }}"');
    assert.deepEqual(rules(inline), ["expression-in-script"]);
    // ` #` inside the quoted value is not a comment
    assert.deepEqual(rules(COMPLIANT.replace("- run: echo hi", '- run: echo "a #${{ github.head_ref }}"')), ["expression-in-script"]);
    const block = COMPLIANT.replace(
      "- run: echo hi",
      "- run: |\n          echo hi\n          # ${{ github.event.pull_request.title }}\n          echo bye",
    );
    assert.deepEqual(rules(block), ["expression-in-script"]);
    const script = COMPLIANT.replace(
      "- run: echo hi",
      "- uses: actions/github-script@" +
        SHA +
        " # v8.0.0\n        with:\n          script: |\n            core.info('${{ github.event.issue.title }}')",
    );
    assert.deepEqual(rules(script), ["expression-in-script"]);
    // through env: is the safe form; an expression in a YAML comment or another key is fine
    const viaEnv = COMPLIANT.replace(
      "- run: echo hi",
      '- run: echo "$REF"\n        env:\n          REF: ${{ github.head_ref }}\n        # not ${{ in }} a script',
    );
    assert.deepEqual(rules(viaEnv), []);
    // the block scalar ends where the indentation drops back
    const after = COMPLIANT.replace("- run: echo hi", "- run: |\n          echo hi\n        env:\n          X: ${{ github.sha }}");
    assert.deepEqual(rules(after), []);
  },
  workflow_policy_rejects_job_containers_and_services() {
    const container = COMPLIANT.replace(
      "    runs-on: ubuntu-26.04\n",
      "    runs-on: ubuntu-26.04\n    container:\n      image: node:26\n",
    );
    assert.ok(rules(container).includes("job-container"));
    const services = COMPLIANT.replace(
      "    runs-on: ubuntu-26.04\n",
      "    runs-on: ubuntu-26.04\n    services:\n      db:\n        image: postgres:18\n",
    );
    assert.ok(rules(services).includes("job-container"));
    // a step input called `container` is no job container
    const input = COMPLIANT.replace(
      "          persist-credentials: false\n",
      "          persist-credentials: false\n          container: x\n",
    );
    assert.deepEqual(rules(input), []);
  },
  workflow_policy_rejects_secrets_inherit() {
    const t = COMPLIANT.replace(
      "    runs-on: ubuntu-26.04\n    steps:\n      - uses: actions/checkout@" +
        SHA +
        " # v7.0.1\n        with:\n          persist-credentials: false\n      - run: echo hi\n",
      "    uses: actions/reusable/.github/workflows/x.yml@" + SHA + " # v1\n    secrets: inherit\n",
    );
    assert.ok(rules(t).includes("secrets-inherit"));
  },
  workflow_policy_requires_checkout_without_credentials() {
    const t = COMPLIANT.replace("        with:\n          persist-credentials: false\n", "");
    assert.ok(rules(t).includes("checkout-persists-credentials"));
  },
  workflow_policy_reports_file_and_line() {
    const v = checkWorkflow(COMPLIANT.replace(`@${SHA}`, "@v4"), "ci.yml");
    assert.match(v[0], /^ci\.yml:\d+: unpinned-uses$/);
  },
  workflow_policy_fails_closed_on_job_permission_variants() {
    const withPerm = (perm, id = "build") =>
      COMPLIANT.replace("    runs-on: ubuntu-26.04\n", `    runs-on: ubuntu-26.04\n${perm}\n`).replace("  build:", `  ${id}:`);
    const bad = (perm, rule, file = "ci.yml") => assert.ok(rules(withPerm(perm), file).includes(rule), perm);
    bad('    permissions: "write-all"', "write-outside-allowed-job");
    bad("    permissions: write-all", "write-outside-allowed-job");
    bad("    permissions: read-all", "write-outside-allowed-job");
    bad("    permissions: { contents: write }", "unsupported-format");
    bad('    permissions:\n      contents: "write"', "unsupported-format");
    bad("    permissions:\n      contents: write", "write-outside-allowed-job");
  },
  workflow_policy_rejects_quoted_job_ids_and_odd_indentation() {
    assert.ok(rules(COMPLIANT.replace("  build:", '  "build":')).includes("unsupported-format"));
    const four = COMPLIANT.replace("jobs:\n  build:", "jobs:\n    build:");
    assert.ok(rules(four).includes("unsupported-format"));
    assert.ok(rules(COMPLIANT.replace("  build:", "  build: {}")).includes("unsupported-format"));
  },
  workflow_policy_checks_uses_anywhere_on_the_line() {
    const flow = COMPLIANT.replace("      - run: echo hi", "      - {uses: evil/x@v1}");
    assert.ok(rules(flow).includes("unsupported-format"));
    const quoted = COMPLIANT.replace(`uses: actions/checkout@${SHA}`, `uses: "actions/checkout@${SHA}"`);
    assert.ok(rules(quoted).includes("unsupported-format"));
  },
  workflow_policy_rejects_local_and_docker_actions() {
    for (const u of ["./.github/actions/x", "docker://alpine:3"]) {
      const t = COMPLIANT.replace("      - run: echo hi", `      - uses: ${u}`);
      assert.ok(rules(t).includes("local-action"), u);
    }
  },
  workflow_policy_requires_a_version_comment() {
    assert.ok(rules(COMPLIANT.replace(" # v7.0.1", "")).includes("missing-version-comment"));
    assert.ok(rules(COMPLIANT.replace(" # v7.0.1", " # pinned")).includes("missing-version-comment"));
  },
  workflow_policy_requires_persist_credentials_under_with() {
    const t = COMPLIANT.replace(
      "        with:\n          persist-credentials: false\n",
      "        env:\n          persist-credentials: false\n",
    );
    assert.ok(rules(t).includes("checkout-persists-credentials"));
  },
  workflow_policy_global_grammar_rejects_odd_keys_and_values() {
    const bad = (t, why) => assert.ok(rules(t).includes("unsupported-format"), why);
    const withLine = (line) => COMPLIANT.replace("      - run: echo hi", line);
    bad(COMPLIANT.replace("permissions:\n  contents: read", '"permissions":\n  contents: read'), "quoted permissions key");
    bad(COMPLIANT.replace("permissions:\n  contents: read", "permissions :\n  contents: read"), "spaced permissions key");
    bad(withLine(`      - "uses": evil/x@v1`), "quoted uses key");
    bad(withLine(`      - uses : evil/x@v1`), "spaced uses key");
    bad(withLine(`      - 'uses' : evil/x@v1`), "quoted uses scalar item");
    bad(withLine(`      - "run": echo hi`), "quoted run key");
    bad(withLine("      - run: [a, b]"), "[ value");
    bad(withLine("      - run: &a echo"), "anchor");
    bad(withLine("      - run: *a"), "alias");
    bad(withLine("      - run: !!str x"), "tag");
    bad(withLine("      - <<: *a"), "merge key");
    bad(withLine("      - run: echo\ttab"), "tab");
    bad("---\n" + COMPLIANT, "document marker");
    bad(COMPLIANT.replace("\njobs:\n  build:", "\njobs: { build: {} }\n  build:"), "flow jobs");
    bad(COMPLIANT.replace("\njobs:\n", "\njobs: x\n"), "inline jobs value");
    bad(COMPLIANT.replace("name: x", "name: x\nfoo: bar"), "unknown top-level key");
    bad(COMPLIANT.replace("permissions:\n  contents: read", "permissions: read-all"), "inline top-level permissions");
  },
  workflow_policy_global_grammar_allows_block_scalars_and_quoted_values() {
    const t = COMPLIANT.replace(
      "      - run: echo hi",
      '      - run: |\n          "x": [y] &z\n          {a}\n      - run: echo "q"\n        env:\n          V: "a: b"',
    );
    assert.deepEqual(checkWorkflow(t, "ci.yml"), []);
  },
  workflow_policy_global_grammar_rejects_multi_line_values() {
    // Only a block scalar may span lines: the rest of a multi-line plain or quoted value would
    // otherwise be read as list items, keys or comments by the line-based rules.
    const withLine = (line) => COMPLIANT.replace("      - run: echo hi", line);
    const bad = (t, rule, why) => assert.ok(rules(t).includes(rule), why);
    bad(withLine("      - run: echo\n          - ${{ github.event.issue.title }}"), "multi-line-plain-value", "plain");
    bad(withLine("      - name: x\n        run: echo\n          ${{ github.event.issue.title }}"), "multi-line-plain-value", "key");
    bad(withLine("      - run: echo\n          # ${{ github.event.issue.title }}"), "multi-line-plain-value", "comment");
    bad(withLine('      - run: "echo hi;\n          x: ${{ github.event.issue.title }}"'), "multi-line-quoted-value", '"');
    bad(withLine("      - run: 'echo hi;\n          x: ${{ github.event.issue.title }}'"), "multi-line-quoted-value", "'");
    bad(
      withLine('      - run: "echo hi;\n          # ${{ github.event.head_commit.message }}"'),
      "multi-line-quoted-value",
      "quoted comment",
    );
    bad(withLine('      - run: "echo \\"hi\\"'), "multi-line-quoted-value", "escaped closing quote");
    bad(withLine("      - run: 'it''s"), "multi-line-quoted-value", "doubled closing quote");
    bad(withLine('      - run: "a" b'), "multi-line-quoted-value", "text after the quote");
    bad(withLine('      - "a'), "multi-line-quoted-value", "list item");
    // a quoted value spread over lines can hide persist-credentials from the checkout check
    const hidden = COMPLIANT.replace(
      "          persist-credentials: false\n",
      "          ref: 'main\n          persist-credentials: false\n          x: y'\n",
    );
    assert.ok(rules(hidden).includes("multi-line-quoted-value"));
    assert.ok(!checkWorkflow(hidden, "ci.yml").some((v) => v.endsWith("unsupported-format")));
  },
  workflow_policy_global_grammar_allows_single_line_quoted_values() {
    const t = COMPLIANT.replace(
      "      - run: echo hi",
      [
        '      - run: "echo hi"',
        '      - run: "a #b" # c',
        '      - run: "say \\"hi\\""',
        "      - run: 'it''s'",
        "      - run: echo 'a",
        "        env:",
        '          A: "x"',
        "          B: 'y'",
      ].join("\n"),
    );
    assert.deepEqual(checkWorkflow(t, "ci.yml"), []);
  },
  workflow_policy_allows_only_printable_ascii_and_lf() {
    const hidden = (ch) => COMPLIANT.replace("name: x", `name: x # a${ch}b: c`);
    for (const [label, ch] of [
      ["lone CR", "\r"],
      ["NEL", "\u0085"],
      ["LS", "\u2028"],
      ["PS", "\u2029"],
      ["NUL", "\0"],
      ["non-ASCII letter", "\u00e4"],
      ["ESC", "\u001b"],
      ["VT", "\u000b"],
    ]) {
      const v = checkWorkflow(hidden(ch), "ci.yml");
      assert.ok(v.length > 0 && v.every((x) => /: unsupported-format$/.test(x)), label);
      assert.match(v[0], /^ci\.yml:1: /, label);
    }
    // CRLF line endings are fine
    assert.deepEqual(checkWorkflow(COMPLIANT.replaceAll("\n", "\r\n"), "ci.yml"), []);
  },
  workflow_policy_cli_fails_without_workflow_files() {
    const dir = mkdtempSync(join(tmpdir(), "rak-wf-"));
    try {
      const r = spawnSync(process.execPath, ["scripts/check-workflows.mjs", dir], { encoding: "utf8" });
      assert.equal(r.status, 1);
      const r2 = spawnSync(process.execPath, ["scripts/check-workflows.mjs", join(dir, "missing")], { encoding: "utf8" });
      assert.equal(r2.status, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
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
