// Tests for scripts/check-lockfiles.mjs (where npm packages come from). Plain Node asserts.
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkFolder, checkLockfile } from "./check-lockfiles.mjs";

const HASH = `sha512-${"A".repeat(86)}==`;
const REG = "https://registry.npmjs.org";
const good = () => ({
  lockfileVersion: 3,
  packages: {
    "": { name: "x", version: "1.0.0" },
    "node_modules/a": { version: "1.2.3", resolved: `${REG}/a/-/a-1.2.3.tgz`, integrity: HASH },
    "node_modules/a/node_modules/@s/b": { version: "2.0.0-rc.1", resolved: `${REG}/@s/b/-/b-2.0.0-rc.1.tgz`, integrity: HASH },
    "node_modules/@typescript/old": {
      name: "typescript",
      version: "6.0.2",
      resolved: `${REG}/typescript/-/typescript-6.0.2.tgz`,
      integrity: HASH,
    },
  },
});
/** The good lock file with the entry of package `a` changed. */
const withA = (change) => {
  const lock = good();
  Object.assign(lock.packages["node_modules/a"], change);
  return checkLockfile(lock);
};

/** The npm, npx and script check commands in a text, wherever they stand on a line: `cd e2e && npm ci`. */
function commandsIn(text) {
  const code = text.replace(/^ *#.*$/gm, "").replace(/^ *(- )?name: .*$|\b(echo|Invoke-Step) "[^"$]*"/gm, ""); // titles
  return [...code.matchAll(/\b(?:np[mx](?:\.\w+)?\s|node scripts\/check-).*?(?= *(?:$|&&|[;|}]))/gm)].map((m) => m[0]);
}
const installs = (command) => !/^(npm (run |test$|audit\b)|npx --no-install |node )/.test(command);

/** These commands of each workflow job and shell script, in their order. */
function npmCommands() {
  const read = (dir, name) => readFileSync(join(dir, name), "utf8");
  const jobs = readdirSync(".github/workflows").flatMap((name) =>
    read(".github/workflows", name)
      .split(/^(?= {2}[\w-]+:$)/m)
      .map((text) => ({ name, text })),
  );
  const scripts = readdirSync("scripts").filter((name) => /\.(sh|ps1)$/.test(name));
  return [...jobs, ...scripts.map((name) => ({ name, text: read("scripts", name) }))].map(({ name, text }) => ({
    name,
    commands: commandsIn(text),
  }));
}

const tests = {
  lockfile_accepts_registry_packages() {
    assert.deepEqual(checkLockfile(good()), []);
  },
  lockfile_accepts_the_real_files() {
    for (const f of ["package-lock.json", "e2e/package-lock.json"]) {
      assert.deepEqual(checkLockfile(JSON.parse(readFileSync(f, "utf8"))), [], f);
    }
  },
  lockfile_rejects_another_host() {
    assert.equal(withA({ resolved: "https://registry.npmjs.org.evil.example/a/-/a-1.2.3.tgz" }).length, 1);
    assert.equal(withA({ resolved: "http://registry.npmjs.org/a/-/a-1.2.3.tgz" }).length, 1);
    assert.equal(withA({ resolved: "git+ssh://git@github.com/a/a.git#0123" }).length, 1);
  },
  lockfile_rejects_another_registry_package_or_version() {
    assert.equal(withA({ resolved: `${REG}/evil/-/evil-1.2.3.tgz` }).length, 1);
    assert.equal(withA({ resolved: `${REG}/a/-/a-1.2.4.tgz` }).length, 1);
  },
  lockfile_rejects_an_unknown_alias() {
    assert.equal(withA({ name: "evil", resolved: `${REG}/evil/-/evil-1.2.3.tgz` }).length, 1);
  },
  lockfile_rejects_a_known_alias_for_another_package() {
    const lock = good();
    Object.assign(lock.packages["node_modules/@typescript/old"], { name: "evil", resolved: `${REG}/evil/-/evil-6.0.2.tgz` });
    assert.equal(checkLockfile(lock).length, 1);
  },
  lockfile_rejects_missing_or_weak_hash() {
    assert.equal(withA({ integrity: undefined }).length, 1);
    assert.equal(withA({ integrity: "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=" }).length, 1);
    assert.equal(withA({ integrity: `${HASH} sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=` }).length, 1);
  },
  lockfile_rejects_links_and_bundled_packages() {
    const lock = good();
    lock.packages["node_modules/l"] = { resolved: "../l", link: true };
    lock.packages["../l"] = { version: "1.0.0" };
    assert.equal(checkLockfile(lock).length, 2);
    assert.equal(withA({ resolved: undefined, inBundle: true }).length, 1);
  },
  lockfile_rejects_files_that_replace_it() {
    const dir = mkdtempSync(join(tmpdir(), "rak-lock-"));
    try {
      writeFileSync(join(dir, ".npmrc"), "fund=false\n");
      assert.deepEqual(checkFolder(dir), []);
      writeFileSync(join(dir, ".npmrc"), "registry=https://evil.example/\n");
      writeFileSync(join(dir, "npm-shrinkwrap.json"), "{}");
      assert.equal(checkFolder(dir).length, 2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    for (const d of [".", "e2e"]) assert.deepEqual(checkFolder(d), [], d);
  },
  lockfile_check_runs_before_every_npm_ci() {
    const CHECK = "node scripts/check-lockfiles.mjs package-lock.json e2e/package-lock.json";
    const installing = npmCommands().filter(({ commands }) => commands.some(installs));
    for (const { name, commands } of installing) {
      const at = `${name}: ${commands.join(" | ")}`;
      // started with `node`: `npm run` would take a `node` that a package installed
      assert.equal(commands[0], CHECK, at);
      for (const c of commands)
        assert.ok(/^(npm (run .*|test|audit .*|ci --ignore-scripts)|npx --no-install .*|node .*)$/.test(c), `${at}: ${c}`);
    }
    const files = ["ci.yml", "coverage.yml", "e2e.yml", "release-linux.sh", "release-macos.sh", "release.ps1"];
    assert.deepEqual([...new Set(installing.map(({ name }) => name))].sort(), files);
  },
  npm_commands_are_found_anywhere_on_a_line() {
    for (const line of [
      "npm ci",
      "      - run: cd e2e && npm ci",
      "        run: npm ci",
      "a; npm ci; b",
      "a || npm ci",
      "FOO=1 npm ci",
      'Invoke-Step "npm ci" { npm ci }',
    ]) {
      assert.deepEqual(commandsIn(line), ["npm ci"], line);
    }
    for (const line of [
      "(cd e2e && npm ci)",
      "npm.cmd ci",
      "npm --prefix e2e ci",
      "npm install",
      "npx x",
      'echo "$(npm ci)"',
      "npm \\\n  ci",
    ]) {
      assert.ok(commandsIn(line).some(installs), line);
    }
    for (const line of ["  # npm ci", "      - name: npm ci", 'echo "==> npm ci"', "sbom-npm.cdx.json x", "pnpm-x y"]) {
      assert.deepEqual(commandsIn(line), [], line);
    }
  },
  action_pins_are_checked_before_npm_ci() {
    const pins = "node scripts/check-action-pins.mjs .github/workflows";
    const job = npmCommands().find(({ commands }) => commands.includes(pins));
    assert.equal(job?.name, "ci.yml");
    assert.ok(job.commands.indexOf(pins) < job.commands.indexOf("npm ci --ignore-scripts"), job.commands.join(" | "));
  },
  lockfile_rejects_other_formats_and_empty_files() {
    assert.equal(checkLockfile({ lockfileVersion: 1, dependencies: {} }).length, 1);
    assert.equal(checkLockfile(null).length, 1);
    assert.equal(checkLockfile({ lockfileVersion: 3, packages: { "": {} } }).length, 1);
  },
};

let failed = 0;
for (const [name, fn] of Object.entries(tests)) {
  try {
    fn();
    console.log(`ok   ${name}`);
  } catch (e) {
    console.log(`FAIL ${name}: ${e.message}`);
    failed++;
  }
}
if (failed > 0) process.exit(1);
