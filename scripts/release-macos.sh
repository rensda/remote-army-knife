#!/usr/bin/env bash
# Builds a macOS release from a clean checkout into dist-release/<version>-macos/:
#   RAK_<v>_universal.dmg (x86_64 + arm64, ad-hoc signed)
#   sbom-rust-macos.cdx.json (CycloneDX)
#   SHA256SUMS-macos.txt (sha256sum format)
# Stops at the first error. Needs: cargo-audit, cargo-deny, cargo-cyclonedx, tauri-cli,
# and the rust targets aarch64-apple-darwin and x86_64-apple-darwin.
# Run: npm run release:mac   (or: bash scripts/release-macos.sh) [--allow-dirty]
set -euo pipefail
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
rm -rf "$out"
mkdir -p "$out"
echo "RAK $version -> $out"

echo "==> npm ci"
npm ci
echo "==> checks (tests, audits, licences, clippy)"
npm run check
echo "==> tauri build (universal)"
cargo tauri build --target universal-apple-darwin

# --- DMG ---------------------------------------------------------------------
dmg_dir="$root/target/universal-apple-darwin/release/bundle/dmg"
dmg="$(find "$dmg_dir" -maxdepth 1 -name "*_${version}_universal.dmg" | head -n 1)"
[ -n "$dmg" ] || { echo "DMG for $version not built in $dmg_dir" >&2; exit 1; }
cp "$dmg" "$out/RAK_${version}_universal.dmg"

# --- SBOM --------------------------------------------------------------------
echo "==> Rust SBOM"
cargo cyclonedx --manifest-path src-tauri/Cargo.toml --format json --override-filename sbom-rust
mv -f src-tauri/sbom-rust.json "$out/sbom-rust-macos.cdx.json"
# cargo-cyclonedx also writes one per workspace member; the app's SBOM already lists them.
find crates -name sbom-rust.json -delete 2>/dev/null || true

# --- checksums ---------------------------------------------------------------
(cd "$out" && LC_ALL=C ls -1 | grep -v '^SHA256SUMS-macos.txt$' | sort | xargs shasum -a 256 > SHA256SUMS-macos.txt)

echo "==> verify"
bash scripts/verify-release-macos.sh "$out"
echo "done:"
ls -l "$out"
