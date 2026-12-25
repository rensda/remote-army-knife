// Checks the npm lock files before anything trusts them. `npm ci` downloads whatever address a
// lock file names and does not compare the package inside with the entry's name, and a lock file
// diff is folded away in a pull request. So every entry must come from the npm registry address
// that belongs to its own name and version, with a sha512 hash, and package.json must lead to it.
// Whether the dependencies and commands in an entry are really those of the package shows only once
// it is there: `--installed` compares them with node_modules. Run that right after `npm ci
// --ignore-scripts`, before any `npm run` or `npx`, and both with `node` itself.
// Usage: node scripts/check-lockfiles.mjs [--installed] <package-lock.json...>
import { existsSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { pathToFileURL } from "node:url";

const REGISTRY = "https://registry.npmjs.org/";
const NAME = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/i;
const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const SHA512 = /^sha512-[A-Za-z0-9+/]{86}==$/;

// What npm writes to the entry of a package from the registry. It reads more than that, for example
// `hasShrinkwrap`: then it also installs what the npm-shrinkwrap.json inside the package names, from
// any address and without a hash.
const FIELDS = new Set(
  [
    "name version resolved integrity license funding engines deprecated workspaces hasInstallScript bin",
    "dev optional devOptional peer os cpu libc dependencies optionalDependencies peerDependencies peerDependenciesMeta",
  ].flatMap((fields) => fields.split(" ")),
);

// Packages installed under another name (`npm:` aliases): folder name -> real package. The name
// inside a lock file entry proves nothing, so a new alias has to be added here by hand.
const ALIASES = new Map([["@typescript/old", "typescript"]]);

// Optional peers that npm writes to the lock file although nothing else needs them (`ajv`: of
// @cyclonedx/cyclonedx-library). npm 10 installs every optional peer that has an entry, so any
// other one is refused; a new one has to be added here by hand.
const OPTIONAL_PEERS = new Set(["ajv"]);

/**
 * Where CI and the release build run `npm ci` (`runs-on:` of those jobs), so where `--installed`
 * compares the packages.
 */
const CI_PLATFORMS = [
  { os: "win32", cpu: "x64" },
  { os: "win32", cpu: "arm64" },
  { os: "darwin", cpu: "arm64" },
  { os: "linux", cpu: "x64", libc: "glibc" },
];

/**
 * Programs that the checks and the release build start. `npm run` looks into node_modules/.bin
 * first, so a command of that name would run in their place. This holds on every platform and
 * before the installation. The commands of npm packages that they start (`vite`, `eslint` ...)
 * are safe in another way: no second package may bring the same one.
 */
const TOOLS = new Set(
  [
    "node npm npx corepack git gh cargo rustc rustdoc rustfmt rustup cc gcc clang cl link as ld lld ar ranlib make cmake nasm perl",
    "python python3 pkg-config xcrun codesign hdiutil lipo dpkg-deb bash sh env cmd powershell pwsh curl tar unzip sha256sum shasum",
    "awk basename cat chmod cp cut dirname find grep head ls mkdir mktemp mv rm sed sleep sort tail tee tr uname wc xargs",
  ].flatMap((names) => names.split(" ")),
);
/** A command as the system finds it: `node.exe` is `node` on Windows, and case does not count there. */
const asFound = (command) => command.toLowerCase().replace(/\.[^.]*$/, "");
const isTool = (command) => TOOLS.has(asFound(command)) || /^(cargo|clang)-/.test(asFound(command));

/** Commands that these packages, and no others, may bring together. */
const SHARED_COMMANDS = new Map([["tsc", "node_modules/@typescript/old, node_modules/typescript"]]);

/** The folder name of an entry, which is the name of the package unless it is an alias. */
function folderOf(path) {
  const at = path.lastIndexOf("node_modules/");
  return at < 0 ? "" : path.slice(at + "node_modules/".length);
}
const nameOf = (path) => ALIASES.get(folderOf(path)) ?? folderOf(path);

/** The commands of an entry or a package.json: name -> file, as npm writes it to the lock file. */
function commandsOf({ bin }, name) {
  let commands = bin ?? {};
  if (typeof bin === "string") commands = { [name.split("/").pop()]: bin };
  if (Array.isArray(bin)) commands = Object.fromEntries(bin.map((file) => [posix.basename(String(file)), file]));
  return Object.fromEntries(Object.entries(commands).map(([command, file]) => [command, posix.normalize(String(file))]));
}

/** npm writes the commands of an entry as name -> file, whatever form the package has. */
const isWrittenByNpm = (bin) =>
  typeof bin === "object" && bin !== null && !Array.isArray(bin) && Object.values(bin).every((file) => typeof file === "string");

/** The fields npm installs other packages for. */
const DEPENDENCIES = ["dependencies", "optionalDependencies", "peerDependencies"];

/** The names of the packages that an entry or a package.json asks for. */
function namesIn(pkg) {
  const isLeftOut = (name) => pkg.peerDependenciesMeta?.[name]?.optional && !OPTIONAL_PEERS.has(name);
  return DEPENDENCIES.flatMap((field) =>
    Object.keys(pkg[field] ?? {}).filter((name) => field !== "peerDependencies" || !isLeftOut(name)),
  );
}

/** The entry that the package at `from` gets for `name`: npm looks inside it first, then further out. */
function lookUp(packages, from, name) {
  for (let dir = from; ; dir = dir.slice(0, Math.max(0, dir.lastIndexOf("node_modules/") - 1))) {
    const path = `${dir ? `${dir}/` : ""}node_modules/${name}`;
    if (Object.hasOwn(packages, path)) return path;
    if (dir === "") return null;
  }
}

/**
 * The entries that package.json leads to. What an entry asks for counts only when `isCompared`
 * says that it is compared with the package: anyone can write a dependency into the others.
 */
function neededEntries(packages, project, isCompared) {
  const needed = new Set();
  const asking = [{ path: "", names: [...namesIn(project), ...Object.keys(project.devDependencies ?? {})] }];
  for (const { path, names } of asking) {
    for (const name of names) {
      const found = lookUp(packages, path, name);
      if (found === null || needed.has(found)) continue;
      needed.add(found);
      if (isCompared(found)) asking.push({ path: found, names: namesIn(packages[found]) });
    }
  }
  return needed;
}

/**
 * Commands that more than one package brings to the project's own node_modules/.bin, where
 * `npm run` looks first. npm links such a command to the package whose path sorts first, so an
 * update of any package could take the place of `vite` or `eslint`.
 */
function commandsBroughtTwice(packages) {
  const owners = new Map();
  for (const [path, entry] of Object.entries(packages)) {
    if (path !== `node_modules/${folderOf(path)}`) continue; // the project itself or inside another package
    for (const command of new Set(Object.keys(commandsOf(entry, nameOf(path))).map(asFound))) {
      owners.set(command, [...(owners.get(command) ?? []), path]);
    }
  }
  return [...owners]
    .map(([command, paths]) => [command, paths.sort().join(", ")])
    .filter(([command, paths]) => paths.includes(", ") && SHARED_COMMANDS.get(command) !== paths)
    .map(([command, paths]) => `${paths}: only one package may bring the command ${JSON.stringify(command)}`);
}

/** Does CI install this entry on one of its platforms? The rules of npm for `os`, `cpu` and `libc`. */
function isForCi({ os, cpu, libc }) {
  const allows = (list, value) =>
    !list || (!list.includes(`!${value}`) && (list.includes(value) || list.every((item) => item.startsWith("!"))));
  return CI_PLATFORMS.some((ci) => allows(os, ci.os) && allows(cpu, ci.cpu) && allows(libc, ci.libc));
}

/**
 * Checks one parsed lock file with the package.json beside it, before `npm ci`. Returns the
 * problems as text, empty when it is fine.
 */
export function checkLockfile(lock, project) {
  if (lock?.lockfileVersion !== 3 || typeof lock.packages !== "object" || lock.packages === null) {
    return ["not a lock file of version 3"];
  }
  const problems = [];
  const needed = neededEntries(lock.packages, project, (path) => isForCi(lock.packages[path]));
  let checked = 0;
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (path === "") continue; // the project itself
    checked++;
    if (!NAME.test(folderOf(path))) {
      problems.push(`${path}: not a package folder`);
      continue;
    }
    const name = nameOf(path);
    if (entry.name !== undefined && entry.name !== name) {
      problems.push(`${path}: is the package ${JSON.stringify(entry.name)} under another name (unknown alias)`);
      continue;
    }
    if (typeof entry.version !== "string" || !VERSION.test(entry.version)) {
      problems.push(`${path}: no exact version`);
      continue;
    }
    const expected = `${REGISTRY}${name}/-/${name.split("/").pop()}-${entry.version}.tgz`;
    if (entry.resolved !== expected) {
      problems.push(`${path}: resolved is ${JSON.stringify(entry.resolved)}, expected ${expected}`);
    }
    if (typeof entry.integrity !== "string" || !SHA512.test(entry.integrity)) {
      problems.push(`${path}: no sha512 integrity`);
    }
    for (const field of Object.keys(entry)) if (!FIELDS.has(field)) problems.push(`${path}: unknown field ${JSON.stringify(field)}`);
    if (!needed.has(path))
      problems.push(`${path}: not needed by package.json or by a package that CI installs (optional peers do not count)`);
    if (entry.bin !== undefined && !isWrittenByNpm(entry.bin)) {
      problems.push(`${path}: commands not as npm writes them: ${JSON.stringify(entry.bin)}`);
      continue;
    }
    for (const command of Object.keys(commandsOf(entry, name))) {
      if (!/^[\w.-]+$/.test(command) || isTool(command)) problems.push(`${path}: may not install a command ${JSON.stringify(command)}`);
    }
  }
  problems.push(...commandsBroughtTwice(lock.packages));
  if (checked === 0) problems.push("no packages found");
  return problems;
}

/** The package folders in `dir`/node_modules and in those of its packages, as in a lock file. */
function installedFolders(dir, from = "") {
  const inside = (path) => {
    const at = join(dir, path);
    if (!existsSync(at)) return [];
    // `.bin`, `.package-lock.json`, `.vite`: no package can have such a name
    return readdirSync(at, { withFileTypes: true }).filter((item) => !item.name.startsWith(".") && !item.isFile());
  };
  const found = [];
  for (const { name } of inside(`${from}node_modules`)) {
    const path = `${from}node_modules/${name}`;
    for (const folder of name.startsWith("@") ? inside(path).map((item) => `${path}/${item.name}`) : [path]) {
      found.push(folder, ...installedFolders(dir, `${folder}/`));
    }
  }
  return found;
}

/**
 * Compares what `npm ci` installed into `dir` with a lock file that passed checkLockfile. Entries
 * for other platforms are not there; the CI job on that platform compares them.
 * @returns {{ compared: number, problems: string[] }}
 */
export function checkInstalled(lock, project, dir) {
  const problems = [];
  const compared = new Set();
  const same = (path, field, entry, pkg) => {
    const text = (value) => JSON.stringify(Object.fromEntries(Object.entries(value ?? {}).sort()));
    const [inLock, inPackage] = [text(entry), text(pkg)];
    if (inLock !== inPackage) problems.push(`${path}: ${field} in the lock file ${inLock}, in the package ${inPackage}`);
  };
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (path === "") continue;
    if (!existsSync(join(dir, path))) {
      if (!entry.optional) problems.push(`${path}: not installed`);
      continue;
    }
    compared.add(path);
    const pkg = JSON.parse(readFileSync(join(dir, path, "package.json"), "utf8"));
    const name = nameOf(path);
    if (pkg.name !== name || pkg.version !== entry.version) {
      problems.push(`${path}: is ${pkg.name} ${pkg.version}, expected ${name} ${entry.version}`);
      continue;
    }
    // npm leaves a package named in both fields only in optionalDependencies
    for (const optional of Object.keys(pkg.optionalDependencies ?? {})) delete pkg.dependencies?.[optional];
    // peerDependenciesMeta says which peers are optional; npm installs the others
    for (const field of [...DEPENDENCIES, "peerDependenciesMeta"]) same(path, field, entry[field], pkg[field]);
    same(path, "bin", commandsOf(entry, name), commandsOf(pkg, name));
  }
  for (const path of installedFolders(dir)) {
    if (!Object.hasOwn(lock.packages, path)) problems.push(`${path}: installed, but not in the lock file`);
  }
  const needed = neededEntries(lock.packages, project, (path) => compared.has(path));
  for (const path of compared) if (!needed.has(path)) problems.push(`${path}: not needed by package.json or by an installed package`);
  return { compared: compared.size, problems };
}

/** Files next to the lock file that make npm ignore it or fetch from another registry. */
export function checkFolder(dir) {
  const problems = [];
  if (existsSync(join(dir, "npm-shrinkwrap.json"))) problems.push("npm-shrinkwrap.json would be used instead");
  const npmrc = join(dir, ".npmrc");
  if (existsSync(npmrc) && /registry/i.test(readFileSync(npmrc, "utf8"))) problems.push(".npmrc sets a registry");
  return problems;
}

// Node resolves links in import.meta.url but not in argv. Without realpathSync a checkout behind a
// link or a Windows junction would end here without a check and without an error.
if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  const installed = process.argv[2] === "--installed";
  const files = process.argv.slice(installed ? 3 : 2);
  if (files.length === 0) {
    console.error("usage: node scripts/check-lockfiles.mjs [--installed] <package-lock.json...>");
    process.exit(2);
  }
  let bad = false;
  for (const file of files) {
    const dir = dirname(file);
    const [lock, project] = [file, join(dir, "package.json")].map((path) => JSON.parse(readFileSync(path, "utf8")));
    let problems;
    if (installed) {
      const result = checkInstalled(lock, project, dir);
      problems = result.problems;
      console.log(`${file}: compared ${result.compared} of ${Object.keys(lock.packages).length - 1} packages with node_modules`);
    } else {
      problems = [...checkFolder(dir), ...checkLockfile(lock, project)];
    }
    for (const problem of problems) {
      console.error(`${file}: ${problem}`);
      bad = true;
    }
  }
  process.exit(bad ? 1 : 0);
}
