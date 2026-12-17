#!/usr/bin/env bash
# Tests verify-release-linux.sh against fake release folders. The package checks run on
# small hand-made files: an ELF header with the AppImage mark, and a .deb built with
# dpkg-deb (skipped where dpkg-deb is missing).
set -u
here="$(cd "$(dirname "$0")" && pwd)"
verify="$here/verify-release-linux.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail=0

# fake_appimage <file> <machine byte, hex>: 64-byte ELF64 header with "AI" 0x02 at offset 8.
fake_appimage() {
  {
    printf '\177ELF\002\001\001\000AI\002\000\000\000\000\000'
    printf '\002\000'
    printf "\\x$2\\000"
    head -c 44 /dev/zero
  } > "$1"
  chmod 0755 "$1"
}

# fake_deb <file> <version> <arch> <depends>
fake_deb() {
  local out="$1" v="$2" arch="$3" depends="$4" root
  root="$(mktemp -d "$work/deb.XXXXXX")"
  mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/usr/share/applications"
  printf '#!/bin/sh\n' > "$root/usr/bin/RAK"
  chmod 0755 "$root/usr/bin/RAK"
  printf '[Desktop Entry]\nName=Remote Army Knife\nExec=RAK\nType=Application\n' \
    > "$root/usr/share/applications/Remote Army Knife.desktop"
  cat > "$root/DEBIAN/control" <<CONTROL
Package: remote-army-knife
Version: $v
Architecture: $arch
Maintainer: test <test@example.invalid>
Depends: $depends
Description: test package
CONTROL
  dpkg-deb --root-owner-group --build "$root" "$out" > /dev/null
}

DEPENDS="libwebkit2gtk-4.1-0, libgtk-3-0, libudev1"
have_dpkg=0
command -v dpkg-deb >/dev/null && have_dpkg=1

# make_good <dir> [deb version] [deb arch] [deb depends]
make_good() {
  local d="$1" v="${2:-9.9.9}" arch="${3:-amd64}" depends="${4:-$DEPENDS}"
  mkdir -p "$d"
  fake_appimage "$d/RAK_9.9.9_x64.AppImage" 3e
  if [ "$have_dpkg" -eq 1 ]; then
    fake_deb "$d/RAK_9.9.9_x64.deb" "$v" "$arch" "$depends"
  else
    echo "deb" > "$d/RAK_9.9.9_x64.deb"
  fi
  echo "{}" > "$d/sbom-rust-linux.cdx.json"
  (cd "$d" && sha256sum RAK_9.9.9_x64.AppImage RAK_9.9.9_x64.deb sbom-rust-linux.cdx.json > SHA256SUMS-linux.txt)
}

resum() { (cd "$1" && LC_ALL=C ls -1 | grep -v '^SHA256SUMS-linux.txt$' | xargs sha256sum > SHA256SUMS-linux.txt); }

# expect <name> <expected exit> <expected output substring or ""> <dir> [--skip-package-checks]
expect() {
  local name="$1" code="$2" needle="$3" dir="$4" out rc
  out="$(bash "$verify" "$dir" ${5:-} 2>&1)"; rc=$?
  if [ "$rc" -ne "$code" ]; then echo "FAIL $name: exit $rc, expected $code"; echo "$out"; fail=1; return; fi
  if [ -n "$needle" ] && ! grep -q -- "$needle" <<<"$out"; then
    echo "FAIL $name: output lacks '$needle'"; echo "$out"; fail=1; return
  fi
  echo "ok   $name"
}

make_good "$work/good"
expect "good folder (files only)" 0 "verified" "$work/good" --skip-package-checks

make_good "$work/changed"
echo "tampered" >> "$work/changed/RAK_9.9.9_x64.deb"
expect "changed file" 1 "checksum mismatch" "$work/changed" --skip-package-checks

make_good "$work/extra"
echo "x" > "$work/extra/extra.txt"
expect "extra file" 1 "not listed" "$work/extra" --skip-package-checks

make_good "$work/arm"
cp "$work/arm/RAK_9.9.9_x64.AppImage" "$work/arm/RAK_9.9.9_arm64.AppImage"
resum "$work/arm"
expect "arm64 file" 1 "only x86-64" "$work/arm" --skip-package-checks

make_good "$work/nodeb"
rm "$work/nodeb/RAK_9.9.9_x64.deb"
resum "$work/nodeb"
expect "missing deb" 1 "Debian package missing" "$work/nodeb" --skip-package-checks

make_good "$work/versions"
mv "$work/versions/RAK_9.9.9_x64.deb" "$work/versions/RAK_9.9.8_x64.deb"
resum "$work/versions"
expect "versions differ" 1 "different versions" "$work/versions" --skip-package-checks

make_good "$work/nosbom"
rm "$work/nosbom/sbom-rust-linux.cdx.json"
expect "missing sbom" 1 "missing" "$work/nosbom" --skip-package-checks

make_good "$work/slash"
echo "$(printf 'a%.0s' $(seq 64))  ../x" >> "$work/slash/SHA256SUMS-linux.txt"
expect "path in sums" 1 "bad line" "$work/slash" --skip-package-checks

# --- package checks ----------------------------------------------------------
make_good "$work/arm-elf"
fake_appimage "$work/arm-elf/RAK_9.9.9_x64.AppImage" b7
resum "$work/arm-elf"
expect "AppImage for another CPU" 1 "not for x86-64" "$work/arm-elf"

make_good "$work/plain-elf"
fake_appimage "$work/plain-elf/RAK_9.9.9_x64.AppImage" 3e
printf '\000\000\000' | dd of="$work/plain-elf/RAK_9.9.9_x64.AppImage" bs=1 seek=8 conv=notrunc status=none
resum "$work/plain-elf"
expect "ELF without the AppImage mark" 1 "AppImage mark" "$work/plain-elf"

make_good "$work/noexec"
chmod 0644 "$work/noexec/RAK_9.9.9_x64.AppImage"
expect "AppImage not executable" 1 "not executable" "$work/noexec"

if [ "$have_dpkg" -eq 1 ]; then
  make_good "$work/full"
  expect "good folder (with package checks)" 0 "verified" "$work/full"

  make_good "$work/debarch" 9.9.9 arm64
  resum "$work/debarch"
  expect "deb for arm64" 1 "architecture must be amd64" "$work/debarch"

  make_good "$work/debversion" 9.9.8
  resum "$work/debversion"
  expect "deb version differs from the name" 1 "does not match the name" "$work/debversion"

  make_good "$work/debdeps" 9.9.9 amd64 "libwebkit2gtk-4.0-37, libgtk-3-0"
  resum "$work/debdeps"
  expect "deb without WebKitGTK 4.1" 1 "depend on libwebkit2gtk-4.1-0" "$work/debdeps"
  expect "deb without libudev" 1 "depend on libudev1" "$work/debdeps"
else
  echo "skip .deb package checks (dpkg-deb missing)"
fi

[ "$fail" -eq 0 ] && echo "all verify-release-linux tests passed"
exit "$fail"
