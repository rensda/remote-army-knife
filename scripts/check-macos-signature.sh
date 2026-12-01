#!/usr/bin/env bash
# Checks the code signature of a macOS app bundle for the protections RAK relies on:
#  - Hardened Runtime is on (dyld then ignores DYLD_* variables, and only libraries
#    signed like the app itself can be loaded);
#  - no entitlement switches one of those protections off again or allows a debugger.
# Usage: check-macos-signature.sh <path to .app>
# Prints one "PROBLEM: ..." line per finding. Exit code 0 = all good, 1 = problems.
set -u
app="${1:-}"
if [ -z "$app" ] || [ ! -d "$app" ]; then
  echo "usage: $0 <app bundle>" >&2
  exit 1
fi
problems=()
add() { problems+=("$1"); }

info="$(codesign -dv "$app" 2>&1)"
if [[ "$info" =~ flags=0x[0-9a-f]+\(([^\)]*)\) ]]; then
  flags=",${BASH_REMATCH[1]},"
  [[ "$flags" == *",runtime,"* ]] || add "Hardened Runtime is off (flags: ${BASH_REMATCH[1]})"
else
  add "no code signature flags found (is the app signed?)"
fi

forbidden=(
  com.apple.security.get-task-allow
  com.apple.security.cs.allow-dyld-environment-variables
  com.apple.security.cs.disable-library-validation
  com.apple.security.cs.allow-unsigned-executable-memory
  com.apple.security.cs.disable-executable-page-protection
  com.apple.security.cs.allow-jit
)
plist="$(mktemp)"
trap 'rm -f "$plist"' EXIT
codesign -d --entitlements - --xml "$app" > "$plist" 2>/dev/null || true
if [ -s "$plist" ]; then
  for key in "${forbidden[@]}"; do
    value="$(/usr/libexec/PlistBuddy -c "Print :$key" "$plist" 2>/dev/null || true)"
    [ "$value" = "true" ] && add "entitlement weakens the runtime: $key"
  done
fi

if [ "${#problems[@]}" -gt 0 ]; then
  for p in "${problems[@]}"; do echo "PROBLEM: $p"; done
  exit 1
fi
echo "signature of $(basename "$app") ok"
exit 0
