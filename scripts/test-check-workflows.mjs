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

/** What job sign in release-publish.yml has to have besides its environment. */
const NEEDS = "    needs:\n      - check\n";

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
    assert.ok(rules(attest.replace("attestations: write", "issues: write"), "release.yml").includes("write-outside-allowed-job"));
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
  workflow_policy_allows_the_writes_of_the_release_jobs() {
    const job = (id, ...perms) =>
      COMPLIANT.replace(
        "    runs-on: ubuntu-26.04\n",
        `    needs:\n      - check\n    runs-on: ubuntu-26.04\n    environment: release-signing\n    permissions:\n${perms.map((p) => `      ${p}\n`).join("")}`,
      )
        .replace("  build:", `  ${id}:`)
        .replace(/ {6}- uses: [^]*(?= {6}- run)/, "");
    const refused = ["write-outside-allowed-job"];
    assert.deepEqual(rules(job("tag", "contents: write", "actions: write"), "release-tag.yml"), []);
    assert.deepEqual(rules(job("tag", "contents: write", "id-token: write"), "release-tag.yml"), refused);
    assert.deepEqual(rules(job("request-approval", "actions: write"), "release.yml"), []);
    assert.deepEqual(rules(job("request-approval", "contents: write"), "release.yml"), refused);
    for (const id of ["check", "sign", "publish"]) {
      assert.deepEqual(rules(job(id, "contents: write", "attestations: read"), "release-publish.yml"), [], id);
      assert.deepEqual(rules(job(id, "actions: write"), "release-publish.yml"), refused, id);
      assert.deepEqual(rules(job(id, "contents: write"), "release.yml"), refused, id);
    }
    assert.deepEqual(rules(job("verify", "contents: write"), "release-publish.yml"), refused);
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
    bad('    runs-on: "ubuntu-\\x6catest"', "escape-in-quoted-value");
    bad('    runs-on: "ubuntu-latest"');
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
  workflow_policy_rejects_expressions_in_shell() {
    // the runner starts the `shell:` template as a command line
    const shell = "bash -c '${{ github.event.pull_request.title }}' {0}";
    const step = (value) => COMPLIANT.replace("- run: echo hi", `- run: echo hi\n        shell: ${value}`);
    assert.deepEqual(rules(step(shell)), ["expression-in-script"]);
    assert.deepEqual(rules(step(`"${shell}"`)), ["expression-in-script"]);
    assert.deepEqual(rules(step(`>-\n          ${shell}`)), ["expression-in-script"]);
    assert.deepEqual(rules(COMPLIANT.replace("- run: echo hi", `- shell: ${shell}\n        run: echo hi`)), ["expression-in-script"]);
    const defaults = `    defaults:\n      run:\n        shell: ${shell}\n`;
    assert.deepEqual(rules(COMPLIANT.replace("    steps:\n", `${defaults}    steps:\n`)), ["expression-in-script"]);
    // the whole map from an expression
    const map = "    defaults:\n      run: ${{ fromJSON(github.event.pull_request.body) }}\n";
    assert.deepEqual(rules(COMPLIANT.replace("    steps:\n", `${map}    steps:\n`)), ["expression-in-script"]);
    // `defaults:` for the whole workflow is no known top-level key
    assert.ok(rules(COMPLIANT.replace("jobs:\n", `defaults:\n  run:\n    shell: ${shell}\njobs:\n`)).includes("unsupported-format"));
    // a fixed shell, and an environment variable SHELL or SCRIPT
    assert.deepEqual(rules(step("bash -e {0}")), []);
    assert.deepEqual(rules(step("bash\n        env:\n          SHELL: ${{ github.sha }}\n          SCRIPT: ${{ github.sha }}")), []);
  },
  workflow_policy_rejects_action_inputs_it_cannot_follow() {
    const script = (body) => COMPLIANT.replace("- run: echo hi", `- uses: actions/github-script@${SHA} # v8.0.0\n        with:${body}`);
    assert.deepEqual(rules(script("\n          script: core.info('hi')")), []);
    // the runner ignores the case of an input name
    for (const name of ["Script", "SCRIPT"]) {
      const t = script(`\n          github-token: x\n          ${name}: core.info('\${{ github.head_ref }}')`);
      assert.deepEqual(rules(t), ["unsupported-format"], name);
    }
    assert.deepEqual(rules(script("\n        - Script: x")), ["unsupported-format"]);
    // all inputs from an expression
    assert.deepEqual(rules(script(" ${{ fromJSON(github.event.pull_request.body) }}")), ["unsupported-format"]);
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
  workflow_policy_accepts_secrets_only_as_a_map() {
    const call = (secrets) =>
      COMPLIANT.replace(/ {4}runs-on: [^]*$/, () => `    uses: actions/reusable/.github/workflows/x.yml@${SHA} # v1\n    ${secrets}\n`);
    const bad = (secrets, rule = "secrets-inherit") => assert.ok(rules(call(secrets)).includes(rule), secrets);
    bad("secrets: inherit");
    bad("secrets:   inherit # comment");
    bad('secrets: "inherit"');
    bad("secrets: 'inherit'");
    bad("secrets: >-\n      inherit");
    bad("secrets: |-\n      inherit");
    bad("secrets: ${{ secrets }}");
    // refused by the grammar
    bad(String.raw`secrets: "\x69nherit"`, "escape-in-quoted-value");
    bad("secrets:\n      inherit", "unsupported-format");
    bad('secrets:\n      "inherit"', "unsupported-format");
    bad("secrets: !!str inherit", "unsupported-format");
    bad("secrets: &a inherit", "unsupported-format");
    bad("secrets: *a", "unsupported-format");
    bad('"secrets": inherit', "unsupported-format");
    bad("? secrets\n    : inherit", "unsupported-format");
    // a map passes this rule (a secret in it is refused by the next one); a line of a script is no key
    assert.deepEqual(rules(call("secrets:\n      TOKEN: ${{ github.token }}")), []);
    assert.deepEqual(rules(call("secrets:\n      TOKEN: ${{ secrets.TOKEN }}")), ["secrets-outside-sign-job"]);
    assert.deepEqual(rules(COMPLIANT.replace("- run: echo hi", "- run: |\n          secrets: inherit")), []);
  },
  workflow_policy_allows_secrets_only_in_the_sign_job() {
    const file = "release-publish.yml";
    const refused = ["secrets-outside-sign-job"];
    const env = (value) => `      - run: echo hi\n        env:\n          KEY: ${value}\n`;
    const sign = (value) => `  sign:\n${NEEDS}    runs-on: ubuntu-26.04\n    environment: release-signing\n    steps:\n${env(value)}`;
    const KEY = "${{ secrets.RAK_SIGNING_KEY }}";
    // every way to write it that the grammar accepts
    const forms = [
      KEY,
      `"${KEY}"`,
      `'a #${KEY}'`,
      "${{ Secrets.KEY }}",
      "${{ SECRETS['KEY'] }}",
      "${{ secrets }}",
      "${{ toJSON(secrets) }}",
      "${{ inputs.rehearsal && 'x' || secrets.KEY }}",
      `|\n            ${KEY}`,
      `>-\n            # ${KEY}`,
      "|\n            ${{\n              secrets.KEY\n            }}",
      "|\n\n            a: ${{ toJson( SECRETS ) }}",
      '"${{\\nsecrets.KEY }}"',
    ];
    assert.deepEqual(rules(COMPLIANT + sign("x"), file), []);
    for (const form of forms) {
      assert.deepEqual(rules(COMPLIANT + sign(form), file), [], form);
      // the same job in another file, also one whose name differs only in the extension
      for (const other of ["ci.yml", "release.yml", "release-publish.yaml"]) {
        assert.deepEqual(rules(COMPLIANT + sign(form), other), refused, `${other}: ${form}`);
      }
      // another job, before and after job sign; the case of a job id counts
      assert.deepEqual(rules(COMPLIANT + env(form) + sign("x"), file), refused, form);
      assert.deepEqual(rules(COMPLIANT + sign("x") + sign(form).replace("  sign:", "  publish:"), file), refused, form);
      assert.deepEqual(rules(COMPLIANT + sign(form).replace("  sign:", "  Sign:"), file), refused, form);
      // `env:` of the whole workflow, before and after `jobs:`
      const topEnv = `env:\n  KEY: ${form}\n`;
      assert.deepEqual(rules(COMPLIANT.replace("jobs:\n", `${topEnv}jobs:\n`) + sign("x"), file), refused, form);
      assert.deepEqual(rules(COMPLIANT + sign("x") + topEnv, file), refused, form);
    }
    // `if:` is an expression without `${{ }}`, a list item can hold one, and so can an action input
    assert.deepEqual(rules(COMPLIANT.replace("- run: echo hi", "- if: secrets.KEY != ''\n        run: echo hi")), refused);
    assert.deepEqual(rules(COMPLIANT.replace("    branches:\n      - main\n", `    branches:\n      - ${KEY}\n`)), refused);
    assert.deepEqual(
      rules(COMPLIANT.replace("persist-credentials: false", `persist-credentials: false\n          token: ${KEY}`)),
      refused,
    );
    // in a script the rule for expressions refuses it, also in job sign
    for (const body of [`echo ${KEY}`, `|\n          # ${KEY}`]) {
      assert.deepEqual(rules(COMPLIANT.replace("- run: echo hi", `- run: ${body}`)), ["expression-in-script"], body);
      assert.deepEqual(rules(COMPLIANT + sign("x").replace("- run: echo hi", `- run: ${body}`), file), ["expression-in-script"], body);
    }
    // the word in a comment line, in a script or as part of a longer name
    const prose = COMPLIANT.replace(
      "- run: echo hi",
      "# no secrets here\n      - run: echo secrets\n        env:\n          NO_SECRETS: my_secrets",
    );
    assert.deepEqual(rules(prose), []);
  },
  workflow_policy_requires_the_environment_in_the_sign_job() {
    const file = "release-publish.yml";
    const refused = ["sign-without-environment"];
    const sign = (...lines) =>
      rules(
        `${COMPLIANT}  sign:\n${NEEDS}${["runs-on: ubuntu-26.04", ...lines].map((l) => `    ${l}\n`).join("")}` +
          "    steps:\n      - run: echo hi\n        env:\n          KEY: ${{ secrets.KEY }}\n",
        file,
      );
    assert.deepEqual(sign("environment: release-signing"), []);
    assert.deepEqual(sign("environment: release-signing # comment"), []);
    assert.deepEqual(sign(), refused);
    for (const name of [
      "release",
      "release-signing-2",
      "Release-Signing",
      '"release-signing"',
      "${{ inputs.environment }}",
      "x # release-signing",
    ]) {
      assert.deepEqual(sign(`environment: ${name}`), refused, name);
    }
    // the name is not on the line of the key
    assert.deepEqual(sign("environment:", "  name: release-signing"), refused);
    assert.deepEqual(sign("environment: >-", "  release-signing"), refused);
    // not a key of the job itself
    assert.deepEqual(sign("# environment: release-signing"), refused);
    assert.deepEqual(sign("env:", "  environment: release-signing"), refused);
    assert.deepEqual(sign("name: |", "  environment: release-signing"), refused);
    // the environment of another job does not count
    const other = COMPLIANT.replace("    steps:\n", "    environment: release-signing\n    steps:\n");
    assert.deepEqual(rules(`${other}  sign:\n${NEEDS}    runs-on: ubuntu-26.04\n    steps:\n      - run: echo hi\n`, file), refused);
    assert.deepEqual(rules(other.replace("  build:\n", `  sign:\n${NEEDS}`).replace(/ {6}- uses: [^]*(?= {6}- run)/, ""), file), []);
    // two environments
    assert.deepEqual(sign("environment: release-signing", "environment: x"), ["duplicate-key"]);
    // the rule is for this file only
    assert.deepEqual(rules(COMPLIANT.replace("  build:", "  sign:")), []);
  },
  workflow_policy_rejects_actions_in_the_sign_job() {
    const file = "release-publish.yml";
    const sign = COMPLIANT.replace("  build:\n", `  sign:\n${NEEDS}`).replace(
      "    steps:\n",
      "    environment: release-signing\n    steps:\n",
    );
    assert.deepEqual(rules(sign, file), ["action-in-sign-job"]);
    assert.deepEqual(rules(sign), []);
    const later = sign.replace(/ {6}- uses: [^]*(?= {6}- run)/, "");
    assert.deepEqual(rules(later, file), []);
    assert.deepEqual(rules(`${later}      - name: x\n        uses: actions/cache@${SHA} # v6.1.0\n`, file), [
      "cache-in-release",
      "action-in-sign-job",
    ]);
    // a reusable workflow
    const call = COMPLIANT.replace(
      / {2}build:[^]*$/,
      `  sign:\n${NEEDS}    environment: release-signing\n    uses: actions/x/.github/workflows/x.yml@${SHA} # v1\n`,
    );
    assert.deepEqual(rules(call, file), ["action-in-sign-job"]);
  },
  workflow_policy_runs_the_sign_job_only_after_job_check() {
    const file = "release-publish.yml";
    const job = (needs, steps = "      - run: echo hi\n") =>
      `${COMPLIANT}  sign:\n${needs}    runs-on: ubuntu-26.04\n    environment: release-signing\n    steps:\n${steps}`;
    assert.deepEqual(rules(job(NEEDS), file), []);
    assert.deepEqual(rules(job("    needs:\n      - check\n      - build\n"), file), []);
    for (const needs of ["", "    needs:\n      - build\n", "    needs:\n      - checks\n", "    # needs:\n    #   - check\n"]) {
      assert.deepEqual(rules(job(needs), file), ["sign-without-check"], needs);
    }
    // not a key of the job itself
    assert.deepEqual(rules(job("    env:\n      needs: x\n"), file), ["sign-without-check"]);
    // with a condition of its own GitHub offers the job for approval also after a failed check
    for (const condition of ["always()", "'!cancelled()'", "failure()"]) {
      assert.deepEqual(rules(job(`${NEEDS}    if: ${condition}\n`), file), ["condition-on-sign-job"], condition);
    }
    assert.deepEqual(rules(job(NEEDS, "      - if: failure()\n        run: echo hi\n"), file), []);
    assert.deepEqual(rules(job("    if: always()\n")), []);
    // a failed check that counts as success, in any job of the file
    const goOn = COMPLIANT.replace("    steps:\n", "    continue-on-error: true\n    steps:\n");
    assert.deepEqual(rules(goOn, file), ["continue-on-error-in-release"]);
    assert.deepEqual(rules(goOn), []);
  },
  workflow_policy_rejects_caches_in_release_workflows() {
    const files = ["release.yml", "release-tag.yml", "release-publish.yml", "release-new.yaml"];
    const step = (...lines) => COMPLIANT.replace("      - run: echo hi", lines.map((l) => `      ${l}`).join("\n"));
    const uses = (action, ...inputs) => [
      `- uses: actions/${action}@${SHA} # v1.0.0`,
      ...(inputs.length ? ["  with:"] : []),
      ...inputs.map((l) => `    ${l}`),
    ];
    const bad = (...lines) => {
      for (const file of files) assert.deepEqual(rules(step(...lines), file), ["cache-in-release"], `${file}: ${lines.join(" | ")}`);
      assert.deepEqual(rules(step(...lines)), [], lines.join(" | ")); // fine in ci.yml
    };
    const ok = (...lines) => {
      for (const file of files) assert.deepEqual(rules(step(...lines), file), [], `${file}: ${lines.join(" | ")}`);
    };
    // the action, also its parts; GitHub ignores the case of a repository name
    for (const action of ["cache", "cache/restore", "cache/save", "Cache"]) bad(...uses(action, "path: target", "key: x"));
    // setup-node caches by itself when package.json names a package manager
    const OFF = "package-manager-cache: false";
    ok(...uses("setup-node", 'node-version: "26"', OFF));
    ok("- with:", `    ${OFF}`, `  uses: actions/setup-node@${SHA} # v1.0.0`);
    bad(...uses("setup-node"));
    bad(...uses("Setup-Node", 'node-version: "26"'));
    bad(...uses("setup-node", 'node-version: "26"', "package-manager-cache: true"));
    bad(...uses("setup-node", 'node-version: "26"', `# ${OFF}`));
    bad(...uses("setup-node", "cache-dependency-path: |", `  ${OFF}`));
    bad(...uses("setup-node"), "  env:", `    ${OFF}`);
    // the `cache` input of the setup actions
    for (const value of ["npm", '"npm"', "true", "${{ inputs.cache }}", ">-\n            npm"]) {
      bad(...uses("setup-node", OFF, `cache: ${value}`));
      bad(...uses("setup-java", `cache: ${value}`));
    }
    ok(...uses("setup-go", "cache: false"));
    // no input: a variable, a job
    ok("- run: echo hi", "  env:", "    cache: x");
    ok("- run: echo hi", "  with:", "    cache: x");
    for (const file of files) assert.deepEqual(rules(COMPLIANT.replace("  build:", "  cache:"), file), [], file);
  },
  workflow_policy_rejects_a_cache_added_to_the_real_release_workflows() {
    for (const file of ["release.yml", "release-tag.yml", "release-publish.yml"]) {
      const text = readFileSync(join(".github/workflows", file), "utf8");
      const off = "          package-manager-cache: false\n";
      assert.ok(text.includes(off), file);
      assert.deepEqual([...new Set(rules(text.replace(off, ""), file))], ["cache-in-release"], file);
      assert.deepEqual([...new Set(rules(text.replace(off, "          cache: npm\n"), file))], ["cache-in-release"], file);
      const cache = `      - uses: actions/cache@${SHA} # v6.1.0\n        with:\n          path: target\n          key: x\n`;
      assert.deepEqual(rules(text.replace("    steps:\n", `    steps:\n${cache}`), file), ["cache-in-release"], file);
    }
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
  workflow_policy_accepts_persist_credentials_only_as_a_checkout_input() {
    const step = (...body) =>
      COMPLIANT.replace(/ {6}- uses: [^]*$/, () => [...body, "      - run: echo hi", ""].join("\n")).replaceAll(
        "CHECKOUT",
        `actions/checkout@${SHA} # v7.0.1`,
      );
    const bad = (...body) => assert.deepEqual(rules(step(...body)), ["checkout-persists-credentials"], body.join("\n"));
    const OPTION = "persist-credentials: false";
    // text in the body of a block scalar, below and above `uses:`
    bad("      - uses: CHECKOUT", "        with:", "          sparse-checkout: |", `            ${OPTION}`);
    bad("      - uses: CHECKOUT", "        with:", "          sparse-checkout: |", "            src", `            ${OPTION}`);
    bad("      - uses: CHECKOUT", "        with:", "          ref: >-", `            ${OPTION}`, "          path: x");
    bad("      - uses: CHECKOUT", "        with:", "          ref: x # |", "          path: |2", `            ${OPTION}`);
    bad("      - uses: CHECKOUT", "        env:", "          A: |", "            with:", `              ${OPTION}`);
    bad(
      "      - env:",
      "          A: |",
      "            - x",
      "              with:",
      `                ${OPTION}`,
      "        uses: CHECKOUT",
    );
    // not directly under the `with:` of this step
    bad("      - uses: CHECKOUT", "        with:", "          ref:", `            ${OPTION}`);
    bad("      - uses: CHECKOUT", "        env:", "          with:", `            ${OPTION}`);
    bad("      - uses: CHECKOUT", "        with:", `          - ${OPTION}`);
    bad("      - uses: CHECKOUT", "        with:", "          - ref: x", `            ${OPTION}`);
    bad("      - uses: CHECKOUT", "      - run: echo", "        with:", `          ${OPTION}`);
    bad("      - run: echo", "        with:", `          ${OPTION}`, "      - uses: CHECKOUT");
    // a comment, another value
    bad("      - uses: CHECKOUT", "        with:", `          # ${OPTION}`, "          ref: x");
    bad("      - uses: CHECKOUT", "        with:", "          persist-credentials: true # false");
    bad("      - uses: CHECKOUT", "        with:", '          persist-credentials: "false"');
    bad("      - uses: CHECKOUT", "        with:", "          persist-credentials: >-", "            false");
    // the option after a block scalar, and a step that does not start with `uses:`
    const ok = (...body) => assert.deepEqual(rules(step(...body)), [], body.join("\n"));
    ok("      - uses: CHECKOUT", "        with:", "          sparse-checkout: |", "            src", `          ${OPTION}`);
    ok(
      "      - name: x",
      "        env:",
      "          A: b",
      "        uses: CHECKOUT",
      "",
      "        with: # c",
      "          ref: x",
      `          ${OPTION} # c`,
    );
    ok("      - with:", `          ${OPTION}`, "        uses: CHECKOUT");
  },
  workflow_policy_rejects_other_spellings_of_an_action() {
    const uses = (value) => rules(COMPLIANT.replace(`actions/checkout@${SHA}`, value).replace("persist-credentials: false", "ref: x"));
    // GitHub ignores the case of a repository name
    assert.deepEqual(uses(`actions/Checkout@${SHA}`), ["checkout-persists-credentials"]);
    // empty, `.` and `..` segments
    for (const path of ["checkout/", "checkout/.", "checkout//", "../evil/action", "x/../../evil", "", "."]) {
      assert.ok(uses(`actions/${path}@${SHA}`).includes("unsupported-format"), path);
    }
    // the value goes on after the SHA: this is a branch or tag name
    for (const rest of [",x", "}", "'x", " x"]) {
      assert.ok(uses(`actions/cache@${SHA}${rest}`).includes("unsupported-format"), rest);
    }
    assert.deepEqual(uses(`actions/cache/restore@${SHA}`), []);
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
  workflow_policy_rejects_escapes_in_double_quoted_values() {
    // YAML decodes `\x7b` to `{`, the rules read the raw text: GitHub would see `${{`, they not.
    const withLine = (line) => COMPLIANT.replace("      - run: echo hi", line);
    const bad = (line) => assert.deepEqual(rules(withLine(line)), ["escape-in-quoted-value"], line);
    bad(String.raw`      - run: "echo $\x7b{ github.event.pull_request.title }}"`);
    bad(String.raw`      - run: "echo \u0024{{ github.event.pull_request.title }}"`);
    bad(String.raw`      - run: "echo \U00000024{{ github.event.pull_request.title }}"`);
    bad(String.raw`      - run: "echo \\\x24{{ github.head_ref }}" # comment`);
    bad("      - name: x\n" + String.raw`        run: "echo $\x7B{ github.head_ref }}"`);
    bad("      - run: echo\n        env:\n" + String.raw`          A: "\x41"`);
    bad("      - run: echo\n        list:\n" + String.raw`          - "\x41"`);
    // every escape except \" \\ and \n, also those that only spell a space or a slash
    for (const e of [..."0abtvfre /N_LP'"]) bad(`      - run: "echo \\${e}"`);
    assert.deepEqual(rules(COMPLIANT.replace("name: x", String.raw`name: "\x41"`)), ["escape-in-quoted-value"]);
    // in a value over two lines (the escaped line break joins them) and in a key
    assert.ok(rules(withLine('      - run: "echo $\\\n          {{ github.head_ref }}"')).includes("multi-line-quoted-value"));
    assert.ok(rules(withLine('      - run: "echo $\\x7b\n          { github.head_ref }}"')).includes("escape-in-quoted-value"));
    assert.ok(rules(withLine(String.raw`      - "r\x75n": echo hi`)).includes("unsupported-format"));
    assert.ok(rules(withLine("      - name: x\n" + String.raw`        "r\x75n": echo hi`)).includes("unsupported-format"));
    // nothing is decoded here: `\\` before an x, single quotes, plain values and block scalars
    for (const line of [
      String.raw`      - run: "say \"hi\"\n"`,
      String.raw`      - run: "a \\x7b"`,
      String.raw`      - run: 'a \x7b'`,
      String.raw`      - run: printf "\x7b"`,
      "      - run: |\n" + String.raw`          "\x7b"`,
    ]) {
      assert.deepEqual(rules(withLine(line)), [], line);
    }
  },
  workflow_policy_rejects_values_that_start_with_an_indicator() {
    const withLine = (line) => COMPLIANT.replace("      - run: echo hi", line);
    const bad = (line) => assert.deepEqual([...new Set(rules(withLine(line)))], ["unsupported-format"], line);
    // looks like a block scalar, but the reader does not know where its body would end
    bad("      - run: |10");
    bad("      - run: |x");
    bad("      - run: >#");
    bad("      - |");
    bad("      - >-");
    // nested lists and explicit keys
    bad("      - - run");
    bad("      - ? run");
    bad("      - run: - x");
    bad("      - run: ? x");
    bad("      ? run");
    bad("      ? run\n      : echo hi");
    // a list of maps at the left margin: `- issues` is no top-level key
    const list = COMPLIANT.replace("on:\n  push:\n    branches:\n      - main\n", "on:\n- issues:\n");
    assert.deepEqual(rules(list), ["unsupported-format"]);
    // `-` and `?` without a space start a plain value
    assert.deepEqual(rules(withLine("      - run: -x\n      - run: ?x")), []);
  },
  workflow_policy_rejects_duplicate_keys() {
    // GitHub refuses them as well (ignoring case); the rules must not depend on which one counts.
    const bad = (t, why) => assert.deepEqual(rules(t), ["duplicate-key"], why);
    const option = "          persist-credentials: false\n";
    bad(COMPLIANT.replace(option, `${option}          persist-credentials: true\n`), "input");
    bad(COMPLIANT.replace(option, `${option}        with:\n          ref: x\n`), "with");
    bad(COMPLIANT.replace("name: x\n", "name: x\nname: y\n"), "top level");
    bad(COMPLIANT.replace("- run: echo hi", "- run: echo hi\n        env:\n          A: x\n          a: y"), "other case");
    bad(`${COMPLIANT}  build:\n    runs-on: ubuntu-26.04\n`, "job id");
    // the same key in another map and in the body of a block scalar
    const ok = COMPLIANT.replace(
      "- run: echo hi",
      "- run: |\n          a: x\n          a: y\n        env:\n          A: x\n      - run: echo\n        env:\n          A: x",
    );
    assert.deepEqual(rules(ok), []);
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
