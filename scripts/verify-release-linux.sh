#!/usr/bin/env bash
# Checks a release folder made by release-linux.sh:
#  - RAK_<v>_x64.AppImage, RAK_<v>_x64.deb, sbom-rust-linux.cdx.json and SHA256SUMS-linux.txt
#    exist, and both packages carry the same version;
#  - no other architecture (arm64, aarch64, i386) is in the folder;
#  - SHA256SUMS-linux.txt lists every other file, and every hash matches;
#  - the AppImage is an executable x86-64 ELF with the AppImage type 2 mark;
#  - the .deb is for amd64, has the version of its name, depends on WebKitGTK 4.1 and
#    libudev, and installs /usr/bin/RAK and a desktop file.
# Usage: verify-release-linux.sh <folder> [--skip-package-checks]
# Exit code 0 = all good, 1 = at least one problem (each one is printed).
set -u
dir="${1:-}"
skip_pkg=0
[ "${2:-}" = "--skip-package-checks" ] && skip_pkg=1
if [ -z "$dir" ] || [ ! -d "$dir" ]; then
  echo "usage: $0 <release folder> [--skip-package-checks]" >&2
  exit 1
fi
problems=()
add() { problems+=("$1"); }

appimage=""
for f in "$dir"/RAK_*_x64.AppImage; do [ -f "$f" ] && appimage="$f" && break; done
[ -n "$appimage" ] || add "AppImage missing: RAK_<version>_x64.AppImage"
deb=""
for f in "$dir"/RAK_*_x64.deb; do [ -f "$f" ] && deb="$f" && break; done
[ -n "$deb" ] || add "Debian package missing: RAK_<version>_x64.deb"
version=""
if [ -n "$appimage" ]; then
  version="$(basename "$appimage")"; version="${version#RAK_}"; version="${version%_x64.AppImage}"
  if [ -n "$deb" ] && [ "$(basename "$deb")" != "RAK_${version}_x64.deb" ]; then
    add "AppImage and .deb have different versions: $(basename "$appimage"), $(basename "$deb")"
  fi
fi
for f in "$dir"/*; do
  [ -f "$f" ] || continue
  case "$(basename "$f")" in
    *arm64*|*aarch64*|*i386*|*i686*|*armhf*) add "only x86-64 is released for Linux: $(basename "$f")" ;;
  esac
done
[ -f "$dir/sbom-rust-linux.cdx.json" ] || add "sbom-rust-linux.cdx.json missing"

# --- checksums ---------------------------------------------------------------
sums="$dir/SHA256SUMS-linux.txt"
if [ ! -f "$sums" ]; then
  add "SHA256SUMS-linux.txt missing"
else
  listed=()
  while IFS= read -r line; do
    [ -z "${line// /}" ] && continue
    if [[ ! "$line" =~ ^([0-9a-f]{64})\ \ ([^/]+)$ ]]; then add "bad line in SHA256SUMS-linux.txt: $line"; continue; fi
    listed+=("${BASH_REMATCH[2]}")
    name="${BASH_REMATCH[2]}"; want="${BASH_REMATCH[1]}"
    if [ -f "$dir/$name" ]; then
      have="$(sha256sum "$dir/$name" | cut -d' ' -f1)"
      [ "$have" = "$want" ] || add "checksum mismatch: $name"
    else
      add "listed but missing: $name"
    fi
  done < "$sums"
  for f in "$dir"/*; do
    [ -f "$f" ] || continue
    base="$(basename "$f")"
    [ "$base" = "SHA256SUMS-linux.txt" ] && continue
    found=0
    for l in ${listed[@]+"${listed[@]}"}; do [ "$l" = "$base" ] && found=1 && break; done
    [ "$found" -eq 1 ] || add "not listed in SHA256SUMS-linux.txt: $base"
  done
fi

# --- package contents --------------------------------------------------------
# Bytes 0-3 ELF magic, 4 = 2 (64 bit), 8-10 "AI" 0x02 (AppImage type 2), 18-19 = 0x3e 0x00 (x86-64).
if [ "$skip_pkg" -eq 0 ] && [ -n "$appimage" ]; then
  head_hex="$(head -c 20 "$appimage" | od -An -tx1 -v | tr -d ' \n')"
  [ "${head_hex:0:8}" = "7f454c46" ] || add "AppImage is not an ELF file"
  [ "${head_hex:8:2}" = "02" ] || add "AppImage is not a 64-bit ELF"
  [ "${head_hex:16:6}" = "414902" ] || add "AppImage lacks the type 2 AppImage mark"
  [ "${head_hex:36:4}" = "3e00" ] || add "AppImage is not for x86-64"
  [ -x "$appimage" ] || add "AppImage is not executable"
fi
if [ "$skip_pkg" -eq 0 ] && [ -n "$deb" ]; then
  if ! command -v dpkg-deb >/dev/null; then
    add "dpkg-deb not found; cannot check the .deb"
  else
    arch="$(dpkg-deb -f "$deb" Architecture 2>/dev/null)"
    [ "$arch" = "amd64" ] || add ".deb architecture must be amd64 (has: ${arch:-none})"
    pkg_version="$(dpkg-deb -f "$deb" Version 2>/dev/null)"
    [ "$pkg_version" = "$version" ] || add ".deb version ${pkg_version:-none} does not match the name ($version)"
    depends="$(dpkg-deb -f "$deb" Depends 2>/dev/null)"
    for need in libwebkit2gtk-4.1-0 libgtk-3-0 libudev1; do
      grep -qE "(^|[ ,])$need([ ,(]|$)" <<<"$depends" || add ".deb does not depend on $need"
    done
    # Lines are "mode owner size date time path"; the path may hold spaces. dpkg-deb writes
    # "./usr/...", the Tauri bundler "usr/...".
    contents="$(dpkg-deb -c "$deb" 2>/dev/null | sed -E 's/^([^ ]+ +){5}//; s|^\./||')"
    grep -qx 'usr/bin/RAK' <<<"$contents" || add ".deb does not install /usr/bin/RAK"
    grep -qE '^usr/share/applications/[^/]+\.desktop$' <<<"$contents" || add ".deb has no desktop file"
  fi
fi

if [ "${#problems[@]}" -gt 0 ]; then
  for p in "${problems[@]}"; do echo "PROBLEM: $p"; done
  exit 1
fi
echo "release $dir verified"
exit 0
