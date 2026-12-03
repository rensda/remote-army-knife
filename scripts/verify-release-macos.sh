#!/usr/bin/env bash
# Checks a release folder made by release-macos.sh:
#  - RAK_<v>_arm64.dmg, sbom-rust-macos.cdx.json and SHA256SUMS-macos.txt exist;
#  - SHA256SUMS-macos.txt lists every other file, and every hash matches;
#  - the app inside the DMG is ad-hoc signed and arm64 only;
#  - its signature has the Hardened Runtime and no weakening entitlement
#    (check-macos-signature.sh).
# Usage: verify-release-macos.sh <folder> [--skip-dmg-checks]
# Exit code 0 = all good, 1 = at least one problem (each one is printed).
set -u
dir="${1:-}"
skip_dmg=0
[ "${2:-}" = "--skip-dmg-checks" ] && skip_dmg=1
if [ -z "$dir" ] || [ ! -d "$dir" ]; then
  echo "usage: $0 <release folder> [--skip-dmg-checks]" >&2
  exit 1
fi
problems=()
add() { problems+=("$1"); }

dmg=""
for f in "$dir"/RAK_*_arm64.dmg; do [ -f "$f" ] && dmg="$f" && break; done
[ -n "$dmg" ] || add "DMG missing: RAK_<version>_arm64.dmg"
for f in "$dir"/RAK_*_universal.dmg; do
  [ -f "$f" ] && add "universal DMG not allowed (Apple Silicon only): $(basename "$f")"
done
[ -f "$dir/sbom-rust-macos.cdx.json" ] || add "sbom-rust-macos.cdx.json missing"

# --- checksums ---------------------------------------------------------------
sums="$dir/SHA256SUMS-macos.txt"
if [ ! -f "$sums" ]; then
  add "SHA256SUMS-macos.txt missing"
else
  listed=()
  while IFS= read -r line; do
    [ -z "${line// /}" ] && continue
    if [[ ! "$line" =~ ^([0-9a-f]{64})\ \ ([^/]+)$ ]]; then add "bad line in SHA256SUMS-macos.txt: $line"; continue; fi
    listed+=("${BASH_REMATCH[2]}")
    name="${BASH_REMATCH[2]}"; want="${BASH_REMATCH[1]}"
    if [ -f "$dir/$name" ]; then
      have="$(shasum -a 256 "$dir/$name" | cut -d' ' -f1)"
      [ "$have" = "$want" ] || add "checksum mismatch: $name"
    else
      add "listed but missing: $name"
    fi
  done < "$sums"
  for f in "$dir"/*; do
    [ -f "$f" ] || continue
    base="$(basename "$f")"
    [ "$base" = "SHA256SUMS-macos.txt" ] && continue
    found=0
    for l in ${listed[@]+"${listed[@]}"}; do [ "$l" = "$base" ] && found=1 && break; done
    [ "$found" -eq 1 ] || add "not listed in SHA256SUMS-macos.txt: $base"
  done
fi

# --- DMG contents ------------------------------------------------------------
if [ "$skip_dmg" -eq 0 ] && [ -n "$dmg" ]; then
  mnt="$(mktemp -d)"
  attached=0
  cleanup() {
    if [ "$attached" -eq 1 ]; then hdiutil detach "$mnt" -quiet || hdiutil detach -force "$mnt" -quiet; fi
    rmdir "$mnt" 2>/dev/null || true
  }
  trap cleanup EXIT
  if hdiutil attach -nobrowse -readonly -mountpoint "$mnt" "$dmg" -quiet; then
    attached=1
    app="$(find "$mnt" -maxdepth 1 -name '*.app' | head -n 1)"
    if [ -z "$app" ]; then
      add "no .app inside the DMG"
    else
      if ! codesign -dv "$app" 2>&1 | grep -q "Signature=adhoc"; then add "app is not ad-hoc signed"; fi
      while IFS= read -r line; do
        [[ "$line" == PROBLEM:\ * ]] && add "${line#PROBLEM: }"
      done < <(bash "$(dirname "$0")/check-macos-signature.sh" "$app")
      bin="$app/Contents/MacOS/RAK"
      if [ ! -f "$bin" ]; then
        add "binary missing: Contents/MacOS/RAK"
      else
        archs="$(lipo -archs "$bin" 2>&1)"
        [ "$archs" = "arm64" ] || add "binary must be arm64 only (has: $archs)"
      fi
    fi
  else
    add "could not mount $(basename "$dmg")"
  fi
fi

if [ "${#problems[@]}" -gt 0 ]; then
  for p in "${problems[@]}"; do echo "PROBLEM: $p"; done
  exit 1
fi
echo "release $dir verified"
exit 0
