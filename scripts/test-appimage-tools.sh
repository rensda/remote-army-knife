#!/usr/bin/env bash
# Tests appimage-tools.sh with file: URLs (no network) and checks that the real manifest
# still matches the tauri-cli version its cache paths were taken from.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
tool="$here/appimage-tools.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail=0
ok() { echo "ok   appimage-tools: $1"; }
bad() { echo "FAIL appimage-tools: $1"; fail=1; }

printf 'apprun' > "$work/a"
printf 'linuxdeploy' > "$work/b"
sha() { sha256sum "$1" | cut -d' ' -f1; }

# good manifest: both files land in the cache, executable; an old file there is replaced
cat > "$work/good.txt" <<M
# comment
file://$work/a $(sha "$work/a") AppRun-x86_64

file://$work/b $(sha "$work/b") linuxdeploy-x/linuxdeploy-x.AppImage
M
mkdir -p "$work/cache"
printf 'stale' > "$work/cache/AppRun-x86_64"
if bash "$tool" "$work/cache" "$work/good.txt" > /dev/null &&
  cmp -s "$work/a" "$work/cache/AppRun-x86_64" &&
  cmp -s "$work/b" "$work/cache/linuxdeploy-x/linuxdeploy-x.AppImage" &&
  [ -x "$work/cache/AppRun-x86_64" ]; then
  ok "installs verified files and replaces an old copy"
else
  bad "installs verified files and replaces an old copy"
fi

# expect_refused <name> <manifest content> <file that must not exist afterwards>
expect_refused() {
  printf '%s\n' "$2" > "$work/m.txt"
  rm -rf "$work/c2"
  if bash "$tool" "$work/c2" "$work/m.txt" > /dev/null 2>&1; then
    bad "$1 (exit 0)"
  elif [ -e "$3" ]; then
    bad "$1 (file installed)"
  else
    ok "$1"
  fi
}
zero=0000000000000000000000000000000000000000000000000000000000000000
expect_refused "wrong hash is refused" "file://$work/a $zero AppRun-x86_64" "$work/c2/AppRun-x86_64"
expect_refused "destination with .. is refused" "file://$work/a $(sha "$work/a") ../escape" "$work/escape"
expect_refused "absolute destination is refused" "file://$work/a $(sha "$work/a") /abs" "$work/c2/abs"
expect_refused "missing column is refused" "file://$work/a $(sha "$work/a")" "$work/c2"
expect_refused "short hash is refused" "file://$work/a abc AppRun-x86_64" "$work/c2/AppRun-x86_64"
expect_refused "http is refused" "http://127.0.0.1:9/a $(sha "$work/a") AppRun-x86_64" "$work/c2/AppRun-x86_64"
expect_refused "empty manifest is refused" "# nothing" "$work/c2/AppRun-x86_64"

# The cache paths in the manifest are tauri-bundler 2.11.0's, which tauri-cli 2.13.0 uses.
if grep -q 'tauri-cli) echo 2.13.0 ;;' "$here/install-ci-tools.sh" && grep -q 'tauri-cli 2.13.0' "$here/appimage-tools.txt"; then
  ok "manifest matches the pinned tauri-cli"
else
  bad "tauri-cli changed: recheck the cache paths in appimage-tools.txt, then update its header"
fi
if [ "$(grep -c '^https://' "$here/appimage-tools.txt")" -eq 4 ]; then
  ok "manifest lists the four tools over https"
else
  bad "manifest lists the four tools over https"
fi

[ "$fail" -eq 0 ] && echo "all appimage-tools tests passed"
exit "$fail"
