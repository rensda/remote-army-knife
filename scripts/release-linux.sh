#!/usr/bin/env bash
# Builds a Linux x86_64 release from a clean checkout into dist-release/<version>-linux/:
#   RAK_<v>_x64.AppImage
#   RAK_<v>_x64.deb (depends on libwebkit2gtk-4.1-0, libgtk-3-0, libudev1)
#   sbom-rust-linux.cdx.json (CycloneDX)
#   SHA256SUMS-linux.txt (sha256sum format)
# Stops at the first error. Needs: cargo-audit, cargo-deny, cargo-cyclonedx, tauri-cli and
# the packages from scripts/install-linux-deps.sh. The AppImage helper programs come from
# scripts/appimage-tools.txt, checked by SHA-256. Build on the oldest supported system
# (Ubuntu 22.04): the AppImage needs at least the glibc it was built with.
# Run: bash scripts/release-linux.sh [--allow-dirty]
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

if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
  echo "the Linux release is built on Linux x86_64 (this is $(uname -s) $(uname -m))" >&2
  exit 1
fi

if [ "$allow_dirty" -eq 0 ]; then
  dirty="$(git status --porcelain)"
  if [ -n "$dirty" ]; then echo "working tree not clean:"; echo "$dirty"; exit 1; fi
fi

version="$(node -p "require('./src-tauri/tauri.conf.json').version")"
out="$root/dist-release/$version-linux"
target_dir="${CARGO_TARGET_DIR:-$root/target}"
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
echo "==> AppImage tools (pinned SHA-256, scripts/appimage-tools.txt)"
# tauri-bundler would download these itself, unchecked, partly from changing upstream
# releases; it uses a file that is already in its tools cache.
tools_cache="${XDG_CACHE_HOME:-$HOME/.cache}/tauri"
bash scripts/appimage-tools.sh "$tools_cache"
export LDAI_RUNTIME_FILE="$tools_cache/rak-type2-runtime-x86_64"
export APPIMAGETOOL_RUNTIME_FILE="$LDAI_RUNTIME_FILE"
echo "==> tauri build (Linux x86_64: AppImage and .deb)"
cargo tauri build --bundles deb,appimage

# --- packages ----------------------------------------------------------------
rm -rf "$out"
mkdir -p "$out"
bundle="$target_dir/release/bundle"
appimage="$(find "$bundle/appimage" -maxdepth 1 -name "*_${version}_amd64.AppImage" | head -n 1)"
[ -n "$appimage" ] || { echo "AppImage for $version not built in $bundle/appimage" >&2; exit 1; }
deb="$(find "$bundle/deb" -maxdepth 1 -name "*_${version}_amd64.deb" | head -n 1)"
[ -n "$deb" ] || { echo ".deb for $version not built in $bundle/deb" >&2; exit 1; }
cp "$appimage" "$out/RAK_${version}_x64.AppImage"
chmod 0755 "$out/RAK_${version}_x64.AppImage"
cp "$deb" "$out/RAK_${version}_x64.deb"

# --- SBOM --------------------------------------------------------------------
echo "==> Rust SBOM"
cargo cyclonedx --manifest-path src-tauri/Cargo.toml --format json --override-filename sbom-rust
mv -f src-tauri/sbom-rust.json "$out/sbom-rust-linux.cdx.json"
# cargo-cyclonedx also writes one per workspace member; the app's SBOM already lists them.
find crates tools -name sbom-rust.json -delete 2>/dev/null || true

# --- checksums ---------------------------------------------------------------
(cd "$out" && LC_ALL=C ls -1 | grep -v '^SHA256SUMS-linux.txt$' | sort | xargs sha256sum > SHA256SUMS-linux.txt)

echo "==> verify"
bash scripts/verify-release-linux.sh "$out"
echo "done:"
ls -l "$out"
# For the comparison before signing on the maintainer's computer (emergency path, rak-sign shows the same hashes).
echo
echo "AppImage SHA-256: $(sha256sum "$out/RAK_${version}_x64.AppImage" | cut -d' ' -f1)  RAK_${version}_x64.AppImage"
echo "deb SHA-256: $(sha256sum "$out/RAK_${version}_x64.deb" | cut -d' ' -f1)  RAK_${version}_x64.deb"
