#!/usr/bin/env bash
# Builds a macOS release from a clean checkout into dist-release/<version>-macos/:
#   RAK_<v>_arm64.dmg (Apple Silicon, ad-hoc signed)
#   sbom-rust-macos.cdx.json (CycloneDX)
#   SHA256SUMS-macos.txt (sha256sum format)
# Stops at the first error. Needs: cargo-audit, cargo-deny, cargo-cyclonedx, tauri-cli,
# and the rust target aarch64-apple-darwin.
# Run: bash scripts/release-macos.sh [--allow-dirty]
#      not with `npm run`: that looks in node_modules/.bin first, also for the `node` of the check below
set -euo pipefail

# A test build (feature update-test: local http update server, test keys) must never become
# a release. Checked before anything else runs.
why=""
[ -n "${RAK_UPDATE_TEST_URL:-}" ] && why="$why RAK_UPDATE_TEST_URL is set;"
case "${CARGO_FEATURES:-}" in *update-test*) why="$why CARGO_FEATURES mentions update-test;" ;; esac
for name in $(compgen -e); do
  case "$name" in TAURI_*)
    case "${!name:-}" in *update-test*) why="$why $name mentions update-test;" ;; esac ;;
  esac
done
case " $* " in *update-test*) why="$why an argument mentions update-test;" ;; esac
if [ -n "$why" ]; then
  echo "refusing to build a release with update-test:$why" >&2
  exit 1
fi

cd "$(dirname "$0")/.."
root="$PWD"

allow_dirty=0
for arg in "$@"; do
  case "$arg" in
    --allow-dirty) allow_dirty=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

if [ "$allow_dirty" -eq 0 ]; then
  dirty="$(git status --porcelain)"
  if [ -n "$dirty" ]; then echo "working tree not clean:"; echo "$dirty"; exit 1; fi
fi

version="$(node -p "require('./src-tauri/tauri.conf.json').version")"
out="$root/dist-release/$version-macos"
echo "RAK $version -> $out"

# Before npm ci and with node itself: `npm run` would take a `node` that a package installed.
echo "==> npm lock files"
node scripts/check-lockfiles.mjs package-lock.json e2e/package-lock.json
echo "==> npm ci"
npm ci --ignore-scripts
# Right after npm ci: nothing of a package may run before this, so no `npm run` and no `npx`.
echo "==> installed npm packages against the lock file"
node scripts/check-lockfiles.mjs --installed package-lock.json
echo "==> checks (tests, audits, licences, clippy)"
npm run check
echo "==> tauri build (Apple Silicon)"
cargo tauri build --target aarch64-apple-darwin

# --- DMG ---------------------------------------------------------------------
rm -rf "$out"
mkdir -p "$out"
dmg_dir="$root/target/aarch64-apple-darwin/release/bundle/dmg"
dmg="$(find "$dmg_dir" -maxdepth 1 -name "*_${version}_aarch64.dmg" | head -n 1)"
[ -n "$dmg" ] || { echo "DMG for $version not built in $dmg_dir" >&2; exit 1; }
cp "$dmg" "$out/RAK_${version}_arm64.dmg"

# --- SBOM --------------------------------------------------------------------
echo "==> Rust SBOM"
cargo cyclonedx --manifest-path src-tauri/Cargo.toml --format json --override-filename sbom-rust
mv -f src-tauri/sbom-rust.json "$out/sbom-rust-macos.cdx.json"
# cargo-cyclonedx also writes one per workspace member; the app's SBOM already lists them.
find crates tools -name sbom-rust.json -delete 2>/dev/null || true

# --- checksums ---------------------------------------------------------------
(cd "$out" && LC_ALL=C ls -1 | grep -v '^SHA256SUMS-macos.txt$' | sort | xargs shasum -a 256 > SHA256SUMS-macos.txt)

echo "==> verify"
bash scripts/verify-release-macos.sh "$out"
echo "done:"
ls -l "$out"
# For the comparison before signing on the maintainer's computer (emergency path, rak-sign shows the same hash).
echo
echo "DMG SHA-256: $(shasum -a 256 "$out/RAK_${version}_arm64.dmg" | cut -d' ' -f1)  RAK_${version}_arm64.dmg"
