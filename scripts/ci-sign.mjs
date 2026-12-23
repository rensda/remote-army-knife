// Builds and signs the update manifest in GitHub Actions (job `sign` of release-publish.yml).
// Does what tools/rak-sign does on a PC, byte for byte, but only with node: built-ins: no
// package code (npm, cargo) may run where the signing key is readable. The committed golden
// files in tools/rak-sign/testdata/golden/ keep both sides equal (test-release-ci.mjs and the
// tests of rak-sign). Change tools/rak-sign/src/manifest.rs or keyfile.rs and this file together.
// No message may contain anything read from the key file or the password.
import * as crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

/** Public half of the release key; the same bytes as RELEASE in crates/rm-update/src/keys.rs. */
export const RELEASE_PUBLIC_KEY = Buffer.from("ARG2Dgj6gHFBZZth3iI5TUC9UXMqYDpBayiF3hCqvAU=", "base64");

// The same values as in crates/rm-update/src/lib.rs.
export const PRODUCT = "app.rak.remote-army-knife";
export const FORMAT = 2;
export const MAX_MANIFEST_BYTES = 65536;
const MAX_DOWNLOAD_BYTES = 209_715_200;

const MSI_LANGS = ["en-US", "de-DE", "fr-FR", "es-ES", "it-IT"];
/** Endings of the files the updater offers; other SUMS lines (sbom) are skipped. */
export const PACKAGE = /\.(msi|zip|dmg|AppImage|deb)$/;

export class SignError extends Error {}

const stop = (msg) => {
  throw new SignError(msg);
};

// --- key file (keyfile.rs) ---------------------------------------------------------

// DER headers for a raw Ed25519 seed (PKCS#8) and a raw public key (SPKI).
const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");

const publicKeyObject = (raw) => crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519, raw]), format: "der", type: "spki" });

function decode(field, text, length) {
  const b = Buffer.from(typeof text === "string" ? text : "", "base64");
  if (b.length !== length || b.toString("base64") !== text) stop(`Schlüsseldatei: Feld „${field}“ ist nicht Base64 von ${length} Bytes`);
  return b;
}

/**
 * HChaCha20: the ChaCha20 rounds without the final addition of the start state. Node has only
 * the full block function, so the addition is taken back; key words are not needed for that.
 */
function hchacha20(key, nonce) {
  const block = crypto.createCipheriv("chacha20", key, nonce).update(Buffer.alloc(64));
  const constants = Buffer.from("expand 32-byte k");
  const out = Buffer.alloc(32);
  for (let i = 0; i < 16; i += 4) {
    out.writeUInt32LE((block.readUInt32LE(i) - constants.readUInt32LE(i)) >>> 0, i);
    out.writeUInt32LE((block.readUInt32LE(48 + i) - nonce.readUInt32LE(i)) >>> 0, 16 + i);
  }
  block.fill(0);
  return out;
}

function argon2id(password, salt, kdf) {
  if (typeof crypto.argon2Sync !== "function") {
    stop(`crypto.argon2Sync fehlt in Node ${process.version}; nötig ist Node 24.7 oder neuer (mit OpenSSL 3.2 oder neuer)`);
  }
  // The same bounds as keyfile.rs.
  const { m_kib: memory, t: passes, p: parallelism } = kdf ?? {};
  const within = (x, min, max) => Number.isInteger(x) && x >= min && x <= max;
  if (!within(memory, 8, 1_048_576) || !within(passes, 1, 16) || !within(parallelism, 1, 16) || memory < 8 * parallelism) {
    stop("Schlüsseldatei: KDF-Parameter nicht unterstützt");
  }
  return crypto.argon2Sync("argon2id", { message: Buffer.from(password), nonce: salt, memory, passes, parallelism, tagLength: 32 });
}

/**
 * Opens the encrypted release key (text of update-key.enc). Only the key named `release`: the
 * reserve key must never be on GitHub, so it is refused before the password is used. The name
 * is authenticated (AAD), so a renamed reserve key does not open.
 * Returns { privateKey, publicKey }, the public key as 32 raw bytes.
 */
export function readKey(json, password) {
  let kf;
  try {
    kf = JSON.parse(json);
  } catch {
    // Not the parser's message: it quotes the text.
    stop("Schlüsseldatei ist kein gültiges JSON");
  }
  if (kf?.format !== 1) stop("Schlüsseldatei: Format nicht unterstützt");
  if (kf.name !== "release") {
    stop("Das ist nicht der Release-Schlüssel. Der Reserveschlüssel darf nie zu GitHub; das Secret dort löschen.");
  }
  const salt = decode("salt", kf.salt, 16);
  const nonce = decode("nonce", kf.nonce, 24);
  const secret = decode("secret", kf.secret, 48); // 32-byte seed + 16-byte tag
  const stored = decode("public", kf.public, 32);

  // XChaCha20-Poly1305: a subkey from the first 16 nonce bytes, then ChaCha20-Poly1305.
  const key = argon2id(password, salt, kf.kdf);
  const subkey = hchacha20(key, nonce.subarray(0, 16));
  const iv = Buffer.concat([Buffer.alloc(4), nonce.subarray(16)]);
  const open = crypto.createDecipheriv("chacha20-poly1305", subkey, iv, { authTagLength: 16 });
  open.setAAD(Buffer.from(kf.name));
  open.setAuthTag(secret.subarray(32));
  const seed = open.update(secret.subarray(0, 32));
  try {
    open.final();
  } catch {
    stop("Falsches Passwort (oder die Schlüsseldatei wurde verändert)");
  }
  const der = Buffer.concat([PKCS8_ED25519, seed]);
  const privateKey = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  for (const b of [key, subkey, seed, der]) b.fill(0);

  const publicKey = Buffer.from(crypto.createPublicKey(privateKey).export({ format: "jwk" }).x, "base64url");
  if (!publicKey.equals(stored)) stop("Schlüsseldatei: gespeicherter öffentlicher Schlüssel passt nicht zum geheimen");
  return { privateKey, publicKey };
}

// --- signature ---------------------------------------------------------------------

/** The content of the .sig file: 88 Base64 characters and a newline. */
export const signBytes = (bytes, privateKey) => Buffer.from(`${crypto.sign(null, bytes, privateKey).toString("base64")}\n`);

/** Whether sig (content of the .sig file) is a signature of bytes under the raw public key. */
export function verifyBytes(bytes, sig, publicKey) {
  const text = sig.toString("latin1");
  const raw = Buffer.from(text, "base64");
  if (raw.length !== 64 || `${raw.toString("base64")}\n` !== text) return false;
  return crypto.verify(null, bytes, publicKeyObject(publicKey), raw);
}

// --- manifest (manifest.rs) --------------------------------------------------------

function read(path) {
  try {
    return readFileSync(path);
  } catch (e) {
    return stop(`${path} nicht lesbar (${e.code})`);
  }
}

/** Strict UTF-8, a byte order mark kept: like Rust's read_to_string. */
function readText(path) {
  const bytes = read(path);
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return stop(`${path} ist kein gültiges UTF-8`);
  }
}

/** Rust's str::trim; JavaScript's own trim() has another idea of white space (U+0085, U+FEFF). */
const trim = (s) => s.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");

/** Date and body of `## <version> – <YYYY-MM-DD>`, without blank lines around the body. */
export function changelogSection(path, version) {
  // The first replace is rak-sign's; the second and the pop are what Rust's lines() does.
  const lines = readText(path).replaceAll("\r\n", "\n").replaceAll("\r\n", "\n").split("\n");
  if (lines.at(-1) === "") lines.pop();
  let released;
  const start = lines.findIndex((l) => {
    const dash = l.indexOf(" \u2013 ", 3);
    if (!l.startsWith("## ") || dash < 0 || trim(l.slice(3, dash)) !== version) return false;
    released = trim(l.slice(dash + 3));
    return true;
  });
  if (start < 0) stop(`Keine Überschrift „## ${version} \u2013 JJJJ-MM-TT“ in ${path}`);
  if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(released)) stop(`Datum von ${version} im CHANGELOG ist nicht JJJJ-MM-TT`);
  const end = lines.findIndex((l, i) => i > start && l.startsWith("## "));
  const body = lines.slice(start + 1, end < 0 ? undefined : end);
  while (body.length > 0 && trim(body.at(-1)) === "") body.pop();
  while (body.length > 0 && trim(body[0]) === "") body.shift();
  return { released, notes: body.join("\n") };
}

/** The manifest entries of one folder, in the order of its SUMS file; every file is hashed again. */
function packageFiles(dir, sumsName, packages) {
  const files = [];
  for (const line of readText(join(dir, sumsName))
    .split("\n")
    .filter((l) => l !== "")) {
    // Stricter than rak-sign (which also takes "*name" and capitals): checkDraft wants it so too.
    const m = /^([0-9a-f]{64}) {2}([^\s/\\]+)$/.exec(line);
    if (!m) stop(`${sumsName}: ungültige Zeile '${line}'`);
    const [, listed, name] = m;
    const known = packages.get(name);
    if (!known) {
      if (PACKAGE.test(name)) stop(`${sumsName}: unerwarteter Dateiname ${name}`);
      continue;
    }
    if (files.some((f) => f.name === name)) stop(`${sumsName}: ${name} doppelt`);
    const data = read(join(dir, name));
    const sha256 = crypto.createHash("sha256").update(data).digest("hex");
    if (sha256 !== listed) stop(`SHA-256 von ${name} passt nicht zu ${sumsName}`);
    if (data.length > MAX_DOWNLOAD_BYTES) stop(`${name} hat ${data.length} Bytes, mehr als der Updater lädt (${MAX_DOWNLOAD_BYTES})`);
    // Field order as in rm_update::File; an undefined lang is left out by JSON.stringify.
    files.push({ name, kind: known.kind, arch: known.arch, lang: known.lang, size: data.length, sha256 });
  }
  const missing = [...packages.keys()].filter((n) => !files.some((f) => f.name === n));
  if (missing.length > 0) stop(`${sumsName}: ${missing.join(", ")} fehlt`);
  return files;
}

function windowsPackages(version, arch) {
  return new Map([
    ...MSI_LANGS.map((lang) => [`RAK_${version}_${arch}_${lang}.msi`, { kind: "windows-msi", arch, lang }]),
    [`RAK_${version}_${arch}_portable.zip`, { kind: "windows-portable", arch }],
  ]);
}

/**
 * The bytes of update-manifest.json. dist is the `dist-release` folder with the layout that
 * manifest.rs describes, changelog the path of CHANGELOG.md.
 */
export function buildManifest(version, dist, changelog) {
  const x64 = packageFiles(join(dist, version), "SHA256SUMS.txt", windowsPackages(version, "x64"));
  const files = [
    ...x64,
    ...packageFiles(join(dist, `${version}-arm64`), "SHA256SUMS-arm64.txt", windowsPackages(version, "arm64")),
    ...packageFiles(
      join(dist, `${version}-macos`),
      "SHA256SUMS-macos.txt",
      new Map([[`RAK_${version}_arm64.dmg`, { kind: "macos-dmg", arch: "arm64" }]]),
    ),
    ...packageFiles(
      join(dist, `${version}-linux`),
      "SHA256SUMS-linux.txt",
      new Map([
        [`RAK_${version}_x64.AppImage`, { kind: "linux-appimage", arch: "x64" }],
        [`RAK_${version}_x64.deb`, { kind: "linux-deb", arch: "x64" }],
      ]),
    ),
  ];
  const manifest = {
    format: FORMAT,
    product: PRODUCT,
    version,
    ...changelogSection(changelog, version),
    assets: legacyAssets(files),
    files,
  };
  // JSON.stringify with two spaces writes the same bytes as serde_json's pretty format.
  const bytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`);
  if (bytes.length > MAX_MANIFEST_BYTES)
    stop(`Das Manifest hätte ${bytes.length} Bytes, der Updater nimmt höchstens ${MAX_MANIFEST_BYTES}`);
  return bytes;
}

/** The list for RAK 1.4-1.6, which do not know `arch`: only the x64 Windows files, without it. */
export function legacyAssets(files) {
  return files.filter((f) => f.arch === "x64" && String(f.kind).startsWith("windows-")).map(({ arch, ...asset }) => asset);
}
