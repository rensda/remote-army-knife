// Tests for scripts/check-lockfiles.mjs (where npm packages come from). Plain Node asserts.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkFolder, checkInstalled, checkLockfile } from "./check-lockfiles.mjs";

const HASH = `sha512-${"A".repeat(86)}==`;
const REG = "https://registry.npmjs.org";
/** The package.json for the good lock file. */
const PROJECT = { dependencies: { a: "^1.0.0" }, devDependencies: { "@typescript/old": "npm:typescript@^6" } };
const good = () => ({
  lockfileVersion: 3,
  packages: {
    "": { name: "x", version: "1.0.0" },
    "node_modules/a": {
      version: "1.2.3",
      resolved: `${REG}/a/-/a-1.2.3.tgz`,
      integrity: HASH,
      dependencies: { "@s/b": "^2.0.0-rc.1" },
    },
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
const withA = (change) =>
  checkLockfile(
    withPackages((p) => Object.assign(p["node_modules/a"], change)),
    PROJECT,
  );
/** The good lock file after `change` to its packages. */
function withPackages(change) {
  const lock = good();
  change(lock.packages);
  return lock;
}
/** A complete entry for the package `name`. */
const entry = (name, more) => ({ version: "1.0.0", resolved: `${REG}/${name}/-/${name}-1.0.0.tgz`, integrity: HASH, ...more });
/** The packages of the good lock file as they come from the registry: path -> package.json. */
const goodPackages = () => ({
  "node_modules/a": { name: "a", version: "1.2.3", dependencies: { "@s/b": "^2.0.0-rc.1" } },
  "node_modules/a/node_modules/@s/b": { name: "@s/b", version: "2.0.0-rc.1" },
  "node_modules/@typescript/old": { name: "typescript", version: "6.0.2" },
});
/** What checkInstalled says when npm installed these packages. */
function installed(lock, packages) {
  const dir = mkdtempSync(join(tmpdir(), "rak-lock-"));
  try {
    for (const [path, pkg] of Object.entries(packages)) {
      mkdirSync(join(dir, path), { recursive: true });
      if (pkg) writeFileSync(join(dir, path, "package.json"), JSON.stringify(pkg));
    }
    return checkInstalled(lock, PROJECT, dir).problems;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
/** The paths of the problems. */
const paths = (problems) => problems.map((p) => p.split(": ")[0]);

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
    assert.deepEqual(checkLockfile(good(), PROJECT), []);
  },
  lockfile_accepts_the_real_files() {
    const read = (...path) => JSON.parse(readFileSync(join(...path), "utf8"));
    for (const dir of [".", "e2e"]) {
      assert.deepEqual(checkLockfile(read(dir, "package-lock.json"), read(dir, "package.json")), [], dir);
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
    assert.equal(checkLockfile(lock, PROJECT).length, 1);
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
    assert.equal(checkLockfile(lock, PROJECT).length, 2);
    assert.equal(withA({ resolved: undefined, inBundle: true }).length, 2);
  },
  lockfile_rejects_packages_with_a_lock_file_of_their_own() {
    // npm installs what that file names, from any address, and no entry here shows it
    for (const field of ["hasShrinkwrap", "_hasShrinkwrap"]) {
      assert.deepEqual(withA({ [field]: true }), [`node_modules/a: unknown field "${field}"`]);
    }
  },
  lockfile_rejects_fields_it_does_not_know() {
    for (const field of ["bundleDependencies", "inBundle", "link", "scripts", "directories", "x"]) {
      assert.deepEqual(withA({ [field]: { x: "1" } }), [`node_modules/a: unknown field "${field}"`]);
    }
    const harmless = { dev: true, license: "MIT", engines: { node: ">=22" }, funding: "https://example.com", deprecated: "old" };
    assert.deepEqual(withA(harmless), []);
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
  lockfile_rejects_packages_that_nothing_asks_for() {
    const unasked = (change) => {
      const problems = checkLockfile(withPackages(change), PROJECT);
      for (const p of problems) assert.match(p, /: not needed by /);
      return paths(problems);
    };
    const X = { x: "^1.0.0" };
    const onlyX = (change) =>
      assert.deepEqual(
        unasked((p) => ((p["node_modules/x"] = entry("x")), change?.(p))),
        ["node_modules/x"],
      );
    onlyX();
    // package.json counts, not its copy in the lock file
    onlyX((p) => (p[""].dependencies = X));
    // npm reads this field in package.json only, and does not write it to an entry
    const dev = withPackages((p) => ((p["node_modules/x"] = entry("x")), (p["node_modules/a"].devDependencies = X)));
    assert.deepEqual(paths(checkLockfile(dev, PROJECT)), ["node_modules/a", "node_modules/x"]);
    // two that only name each other
    const pair = (p) => {
      p["node_modules/x"] = entry("x", { dependencies: { y: "^1.0.0" } });
      p["node_modules/y"] = entry("y", { dependencies: X });
    };
    assert.deepEqual(unasked(pair), ["node_modules/x", "node_modules/y"]);
    // `a` finds its own @s/b, and @typescript/old asks for none
    const nested = "node_modules/@typescript/old/node_modules/@s/b";
    assert.deepEqual(
      unasked((p) => (p[nested] = p["node_modules/a/node_modules/@s/b"])),
      [nested],
    );
    for (const field of ["dependencies", "optionalDependencies", "peerDependencies"]) {
      const needed = (p) => {
        p["node_modules/x"] = entry("x");
        p["node_modules/a/node_modules/@s/b"][field] = X;
      };
      assert.deepEqual(unasked(needed), [], field);
    }
  },
  lockfile_rejects_packages_that_only_an_optional_peer_leads_to() {
    // npm 10 installs such an entry, npm 11 does not
    const problems = (name, mark) =>
      paths(
        checkLockfile(
          withPackages((p) => {
            Object.assign(p["node_modules/a"], { peerDependencies: { [name]: "^1.0.0" }, peerDependenciesMeta: { [name]: mark } });
            p[`node_modules/${name}`] = entry(name, { optional: true, peer: true });
          }),
          PROJECT,
        ),
      );
    assert.deepEqual(problems("x", { optional: true }), ["node_modules/x"]);
    assert.deepEqual(problems("x", { optional: false }), []);
    assert.deepEqual(problems("ajv", { optional: true }), []); // in the list of the script
    // the mark counts for the peer only, not for a real dependency of that name
    const lock = withPackages((p) => {
      Object.assign(p["node_modules/a"].dependencies, { x: "^1.0.0" });
      Object.assign(p["node_modules/a"], { peerDependencies: { x: "^1.0.0" }, peerDependenciesMeta: { x: { optional: true } } });
      p["node_modules/x"] = entry("x");
    });
    assert.deepEqual(checkLockfile(lock, PROJECT), []);
  },
  lockfile_rejects_packages_that_only_another_platform_needs() {
    const problems = (platform) => {
      const lock = withPackages((p) => {
        p["node_modules/a"].optionalDependencies = { "a-native": "1.0.0" };
        p["node_modules/a-native"] = entry("a-native", { optional: true, ...platform, dependencies: { x: "^1.0.0" } });
        p["node_modules/x"] = entry("x", { optional: true });
      });
      return paths(checkLockfile(lock, PROJECT));
    };
    for (const platform of [
      { os: ["freebsd"], cpu: ["x64"] },
      { cpu: ["wasm32"] },
      { os: ["darwin"], cpu: ["x64"] },
      { os: ["linux"], cpu: ["arm64"] },
      { os: ["linux"], cpu: ["x64"], libc: ["musl"] },
      { os: ["!win32", "!darwin", "!linux"] },
    ]) {
      assert.deepEqual(problems(platform), ["node_modules/x"], JSON.stringify(platform));
    }
    for (const platform of [
      {},
      { os: ["win32"], cpu: ["x64", "arm64"] },
      { os: ["darwin"] },
      { os: ["linux"], cpu: ["x64"], libc: ["glibc"] },
      { os: ["!win32"] },
    ]) {
      assert.deepEqual(problems(platform), [], JSON.stringify(platform));
    }
  },
  lockfile_rejects_commands_with_the_name_of_a_build_tool() {
    for (const name of [
      "node",
      "npm",
      "npx",
      "cargo",
      "git",
      "as",
      "bash",
      "sh",
      "Node",
      "node.exe",
      "cargo-audit",
      "rustc",
      "../x",
      "a b",
    ]) {
      assert.equal(withA({ bin: { ok: "a.js", [name]: "b.js" } }).length, 1, name);
    }
    for (const name of ["a", "node-which", "semver", "tsc6"]) assert.deepEqual(withA({ bin: { [name]: "a.js" } }), [], name);
    // a command without a name of its own has the one of the package
    const lock = withPackages((p) => {
      p["node_modules/a"].dependencies.git = "^1.0.0";
      p["node_modules/git"] = entry("git", { bin: "a.js" });
    });
    assert.deepEqual(paths(checkLockfile(lock, PROJECT)), ["node_modules/git"]);
  },
  lockfile_rejects_commands_in_a_form_npm_does_not_write() {
    // npm also takes a list and names each command after its file, here `node`
    for (const bin of [["bin/node"], "bin/a.js", null, [], { ok: ["a.js"] }]) {
      assert.deepEqual(paths(withA({ bin })), ["node_modules/a"], JSON.stringify(bin));
    }
  },
  lockfile_rejects_a_command_that_two_packages_bring() {
    // npm links it to the one whose path sorts first, so a package could replace `vite` or `eslint`
    const problems = (names, path = "node_modules/b") => {
      const lock = withPackages((p) => {
        p["node_modules/a"].dependencies.b = "^1.0.0";
        p["node_modules/a"].dependencies.vite = "^1.0.0";
        p["node_modules/vite"] = entry("vite", { bin: { vite: "bin/vite.js" } });
        p[path] = entry("b", { bin: Object.fromEntries(names.map((name) => [name, "x.js"])) });
      });
      return paths(checkLockfile(lock, PROJECT));
    };
    assert.deepEqual(problems(["b"]), []);
    // `Vite` is the same file on Windows and macOS, `vite.cmd` the same command on Windows
    for (const name of ["vite", "Vite", "vite.cmd"]) {
      assert.deepEqual(problems([name]), ["node_modules/b, node_modules/vite"], name);
    }
    // inside another package it is not in the PATH of `npm run`
    assert.deepEqual(problems(["vite"], "node_modules/a/node_modules/b"), []);
  },
  lockfile_accepts_tsc_from_both_typescript_packages_only() {
    const withTsc = (change) => {
      const lock = withPackages((p) => {
        p["node_modules/@typescript/old"].bin = { tsc: "bin/tsc" };
        p["node_modules/typescript"] = entry("typescript", { bin: { tsc: "bin/tsc" } });
        change?.(p);
      });
      return paths(checkLockfile(lock, { ...PROJECT, dependencies: { ...PROJECT.dependencies, typescript: "^7", c: "1" } }));
    };
    assert.deepEqual(withTsc(), []);
    const third = "node_modules/@typescript/old, node_modules/c, node_modules/typescript";
    assert.deepEqual(
      withTsc((p) => (p["node_modules/c"] = entry("c", { bin: { tsc: "x.js" } }))),
      [third],
    );
    // the exception is for these two packages, not for the command
    assert.deepEqual(
      withTsc((p) => {
        p["node_modules/c"] = entry("c", { bin: { tsc: "x.js" } });
        delete p["node_modules/@typescript/old"].bin;
      }),
      ["node_modules/c, node_modules/typescript"],
    );
  },
  installed_packages_match_the_lock_file() {
    assert.deepEqual(installed(good(), goodPackages()), []);
    // npm writes some fields in another form than the package
    const lock = withPackages((p) =>
      Object.assign(p["node_modules/a"], { bin: { a: "bin/a.js" }, optionalDependencies: { f: "1", g: "1" } }),
    );
    const packages = goodPackages();
    const a = packages["node_modules/a"];
    Object.assign(a, { bin: "./bin/a.js", optionalDependencies: { g: "1", f: "1" }, peerDependencies: {} });
    a.dependencies.f = "1"; // npm leaves it out here, it is optional
    assert.deepEqual(installed(lock, packages), []);
    a.bin = { a: "./bin/a.js" };
    assert.deepEqual(installed(lock, packages), []);
    lock.packages["node_modules/a"].bin = { "a.js": "bin/a.js" };
    a.bin = ["./bin/a.js"];
    assert.deepEqual(installed(lock, packages), []);
  },
  installed_packages_reject_an_invented_dependency() {
    for (const field of ["dependencies", "optionalDependencies", "peerDependencies"]) {
      const lock = withPackages((p) => {
        p["node_modules/a"][field] = { ...p["node_modules/a"][field], x: "^1.0.0" };
        p["node_modules/x"] = entry("x", { bin: { eslint: "x.js" } });
      });
      assert.deepEqual(checkLockfile(lock, PROJECT), [], field); // nothing to see before npm ci
      const x = { name: "x", version: "1.0.0", bin: { eslint: "x.js" } };
      const problems = installed(lock, { ...goodPackages(), "node_modules/x": x });
      assert.equal(problems.length, 1, field);
      assert.ok(problems[0].startsWith(`node_modules/a: ${field} `), problems[0]);
    }
  },
  installed_packages_reject_a_peer_that_is_no_longer_optional() {
    const peers = { peerDependencies: { x: "^1.0.0" }, peerDependenciesMeta: { x: { optional: true } } };
    const packages = goodPackages();
    Object.assign(packages["node_modules/a"], peers);
    const lock = (meta) => withPackages((p) => Object.assign(p["node_modules/a"], peers, { peerDependenciesMeta: meta }));
    assert.deepEqual(installed(lock(peers.peerDependenciesMeta), packages), []);
    // without the mark npm installs `x`, and nothing is wrong with the lock file on its own
    packages["node_modules/x"] = { name: "x", version: "1.0.0" };
    for (const meta of [undefined, {}, { x: { optional: false } }]) {
      const changed = lock(meta);
      changed.packages["node_modules/x"] = entry("x");
      assert.deepEqual(checkLockfile(changed, PROJECT), []);
      const problems = installed(changed, packages);
      assert.equal(problems.length, 1, JSON.stringify(meta));
      assert.ok(problems[0].startsWith("node_modules/a: peerDependenciesMeta "), problems[0]);
    }
  },
  installed_packages_reject_an_invented_command() {
    const lock = withPackages((p) => (p["node_modules/a"].bin = { eslint: "index.js" }));
    assert.deepEqual(paths(installed(lock, goodPackages())), ["node_modules/a"]);
    const packages = goodPackages();
    packages["node_modules/a"].bin = { a: "index.js" };
    assert.deepEqual(paths(installed(lock, packages)), ["node_modules/a"]);
  },
  installed_packages_reject_another_package_or_version() {
    for (const change of [{ version: "1.2.4" }, { name: "b" }]) {
      const packages = goodPackages();
      Object.assign(packages["node_modules/a"], change);
      assert.deepEqual(paths(installed(good(), packages)), ["node_modules/a"], JSON.stringify(change));
    }
    assert.throws(() => installed(good(), { ...goodPackages(), "node_modules/a": null }), /ENOENT/); // no package.json
  },
  installed_packages_reject_a_folder_that_the_lock_file_does_not_name() {
    const extra = (...folders) =>
      paths(installed(good(), { ...goodPackages(), ...Object.fromEntries(folders.map((f) => [f, { name: "x", version: "1.0.0" }])) }));
    for (const folder of ["node_modules/x", "node_modules/@s/x", "node_modules/a/node_modules/x", "node_modules/a/node_modules/@s/x"]) {
      assert.deepEqual(extra(folder), [folder]);
    }
    // what npm and Vite put there themselves
    assert.deepEqual(extra("node_modules/.bin", "node_modules/.vite", "node_modules/a/node_modules/.bin"), []);
    // deeper inside a package it is one of its own files, which the hash covers
    assert.deepEqual(extra("node_modules/a/test/node_modules/x"), []);
  },
  installed_packages_may_lack_only_optional_ones() {
    const lock = withPackages((p) => {
      p["node_modules/a"].optionalDependencies = { x: "^1.0.0" };
      p["node_modules/x"] = entry("x", { optional: true, os: ["win32"], dependencies: { y: "^1.0.0" } });
      p["node_modules/y"] = entry("y", { optional: true });
    });
    const packages = goodPackages();
    packages["node_modules/a"].optionalDependencies = { x: "^1.0.0" };
    assert.deepEqual(installed(lock, packages), []);
    // `y` is there, but `x`, which asks for it, is not and could not be compared
    packages["node_modules/y"] = { name: "y", version: "1.0.0" };
    assert.deepEqual(paths(installed(lock, packages)), ["node_modules/y"]);
    packages["node_modules/x"] = { name: "x", version: "1.0.0", dependencies: { y: "^1.0.0" } };
    assert.deepEqual(installed(lock, packages), []);
    delete packages["node_modules/a/node_modules/@s/b"];
    assert.deepEqual(paths(installed(lock, packages)), ["node_modules/a/node_modules/@s/b"]);
    // before npm ci
    assert.equal(installed(good(), {}).length, 3);
  },
  lockfile_cli_fails_when_there_is_a_problem() {
    const dir = mkdtempSync(join(tmpdir(), "rak-lock-"));
    try {
      const write = (name, value) => writeFileSync(join(dir, name), JSON.stringify(value));
      const run = (...args) => spawnSync(process.execPath, ["scripts/check-lockfiles.mjs", ...args], { encoding: "utf8" });
      const file = join(dir, "package-lock.json");
      write("package.json", PROJECT);
      write("package-lock.json", good());
      assert.equal(run(file).status, 0);
      // nothing is installed there
      const r = run("--installed", file);
      assert.equal(r.status, 1);
      assert.match(r.stdout, /compared 0 of 3 packages/);
      assert.match(r.stderr, /node_modules\/a: not installed/);
      write("package.json", {});
      assert.equal(run("package-lock.json", file).status, 1);
      assert.equal(run("--installed").status, 2);
      // also in a folder that a link leads to
      mkdirSync(join(dir, "real"));
      copyFileSync("scripts/check-lockfiles.mjs", join(dir, "real", "check-lockfiles.mjs"));
      symlinkSync(join(dir, "real"), join(dir, "linked"), "junction");
      const linked = spawnSync(process.execPath, [join(dir, "linked", "check-lockfiles.mjs"), file], { encoding: "utf8" });
      assert.equal(linked.status, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
  lockfile_check_runs_before_every_npm_ci() {
    const CHECK = "node scripts/check-lockfiles.mjs package-lock.json e2e/package-lock.json";
    const installing = npmCommands().filter(({ commands }) => commands.some(installs));
    for (const { name, commands } of installing) {
      const at = `${name}: ${commands.join(" | ")}`;
      // started with `node`: `npm run` would take a `node` that a package installed
      assert.equal(commands[0], CHECK, at);
      // and right after it, before anything it installed can run, the comparison
      let folder = "";
      commands.forEach((c, i) => {
        if (!c.startsWith("npm ci")) return;
        assert.equal(commands[i + 1], `node scripts/check-lockfiles.mjs --installed ${folder}package-lock.json`, at);
        folder = "e2e/"; // the second one of a job is for e2e/
      });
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
    assert.equal(checkLockfile({ lockfileVersion: 1, dependencies: {} }, {}).length, 1);
    assert.equal(checkLockfile(null, {}).length, 1);
    assert.equal(checkLockfile({ lockfileVersion: 3, packages: { "": {} } }, {}).length, 1);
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
