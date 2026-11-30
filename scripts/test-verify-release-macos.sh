#!/usr/bin/env bash
# Tests verify-release-macos.sh against fake release folders (DMG checks skipped).
set -u
here="$(cd "$(dirname "$0")" && pwd)"
verify="$here/verify-release-macos.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail=0

make_good() {
  local d="$1"
  mkdir -p "$d"
  echo "dmg" > "$d/RAK_9.9.9_universal.dmg"
  echo "{}" > "$d/sbom-rust-macos.cdx.json"
  (cd "$d" && shasum -a 256 RAK_9.9.9_universal.dmg sbom-rust-macos.cdx.json > SHA256SUMS-macos.txt)
}

# expect <name> <expected exit> <expected output substring or ""> <dir>
expect() {
  local name="$1" code="$2" needle="$3" dir="$4" out rc
  out="$(bash "$verify" "$dir" --skip-dmg-checks 2>&1)"; rc=$?
  if [ "$rc" -ne "$code" ]; then echo "FAIL $name: exit $rc, expected $code"; echo "$out"; fail=1; return; fi
  if [ -n "$needle" ] && ! grep -q -- "$needle" <<<"$out"; then
    echo "FAIL $name: output lacks '$needle'"; echo "$out"; fail=1; return
  fi
  echo "ok   $name"
}

make_good "$work/good"
expect "good folder" 0 "verified" "$work/good"

make_good "$work/changed"
echo "tampered" >> "$work/changed/RAK_9.9.9_universal.dmg"
expect "changed file" 1 "checksum mismatch" "$work/changed"

make_good "$work/extra"
echo "x" > "$work/extra/extra.txt"
expect "extra file" 1 "not listed" "$work/extra"

make_good "$work/nosbom"
rm "$work/nosbom/sbom-rust-macos.cdx.json"
expect "missing sbom" 1 "missing" "$work/nosbom"

make_good "$work/slash"
echo "$(printf 'a%.0s' $(seq 64))  ../x" >> "$work/slash/SHA256SUMS-macos.txt"
expect "path in sums" 1 "bad line" "$work/slash"

[ "$fail" -eq 0 ] && echo "all verify-release-macos tests passed"
exit "$fail"
