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
  echo "dmg" > "$d/RAK_9.9.9_arm64.dmg"
  echo "{}" > "$d/sbom-rust-macos.cdx.json"
  (cd "$d" && shasum -a 256 RAK_9.9.9_arm64.dmg sbom-rust-macos.cdx.json > SHA256SUMS-macos.txt)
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
echo "tampered" >> "$work/changed/RAK_9.9.9_arm64.dmg"
expect "changed file" 1 "checksum mismatch" "$work/changed"

make_good "$work/extra"
echo "x" > "$work/extra/extra.txt"
expect "extra file" 1 "not listed" "$work/extra"

make_good "$work/universal"
mv "$work/universal/RAK_9.9.9_arm64.dmg" "$work/universal/RAK_9.9.9_universal.dmg"
(cd "$work/universal" && shasum -a 256 RAK_9.9.9_universal.dmg sbom-rust-macos.cdx.json > SHA256SUMS-macos.txt)
expect "universal_dmg_name_fails" 1 "universal" "$work/universal"

make_good "$work/nosbom"
rm "$work/nosbom/sbom-rust-macos.cdx.json"
expect "missing sbom" 1 "missing" "$work/nosbom"

make_good "$work/slash"
echo "$(printf 'a%.0s' $(seq 64))  ../x" >> "$work/slash/SHA256SUMS-macos.txt"
expect "path in sums" 1 "bad line" "$work/slash"

# --- check-macos-signature.sh against small signed app bundles ---------------
sigcheck="$here/check-macos-signature.sh"

# make_app <dir> <codesign options...>: a minimal .app signed ad-hoc with the options.
make_app() {
  local app="$1"; shift
  mkdir -p "$app/Contents/MacOS"
  printf 'int main(void){return 0;}' > "$work/main.c"
  clang -o "$app/Contents/MacOS/t" "$work/main.c"
  cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>t</string>
<key>CFBundleIdentifier</key><string>test.rak.sigcheck</string>
</dict></plist>
PLIST
  codesign -s - -f "$@" "$app" 2>/dev/null
}

# expect_sig <name> <expected exit> <expected output substring> <app>
expect_sig() {
  local name="$1" code="$2" needle="$3" app="$4" out rc
  out="$(bash "$sigcheck" "$app" 2>&1)"; rc=$?
  if [ "$rc" -ne "$code" ]; then echo "FAIL $name: exit $rc, expected $code"; echo "$out"; fail=1; return; fi
  if ! grep -q -- "$needle" <<<"$out"; then echo "FAIL $name: output lacks '$needle'"; echo "$out"; fail=1; return; fi
  echo "ok   $name"
}

if command -v clang >/dev/null && command -v codesign >/dev/null; then
  make_app "$work/runtime.app" --options runtime
  expect_sig "hardened runtime" 0 "ok" "$work/runtime.app"

  make_app "$work/plain.app"
  expect_sig "no hardened runtime" 1 "Hardened Runtime is off" "$work/plain.app"

  ent="$work/weak.entitlements"
  cat > "$ent" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.security.cs.allow-dyld-environment-variables</key><true/>
<key>com.apple.security.get-task-allow</key><true/>
</dict></plist>
PLIST
  make_app "$work/weak.app" --options runtime --entitlements "$ent"
  expect_sig "dyld entitlement" 1 "allow-dyld-environment-variables" "$work/weak.app"
  expect_sig "debugger entitlement" 1 "get-task-allow" "$work/weak.app"

  mkdir -p "$work/unsigned.app/Contents"
  expect_sig "unsigned app" 1 "no code signature" "$work/unsigned.app"
else
  echo "skip signature checks (clang or codesign missing)"
fi

[ "$fail" -eq 0 ] && echo "all verify-release-macos tests passed"
exit "$fail"
