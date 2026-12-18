#!/usr/bin/env bash
# Puts the helper programs for the Linux AppImage into tauri's tools cache, each checked
# against its SHA-256 in scripts/appimage-tools.txt. tauri-bundler skips its own (unchecked)
# download when a file is already there, so the build uses exactly these files. A file whose
# hash differs is not installed and the script fails, so a changed upstream file stops the
# build instead of ending up in the AppImage. Files already in the cache are replaced.
# Usage: bash scripts/appimage-tools.sh <tools cache dir> [manifest]
set -euo pipefail

cache="${1:?usage: appimage-tools.sh <tools cache dir> [manifest]}"
manifest="${2:-$(cd "$(dirname "$0")" && pwd)/appimage-tools.txt}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

count=0
while read -r url sha dest rest; do
  case "$url" in "" | "#"*) continue ;; esac
  if [ -z "$dest" ] || [ -n "$rest" ] || ! [[ "$sha" =~ ^[0-9a-f]{64}$ ]]; then
    echo "bad line in $manifest: $url $sha $dest $rest" >&2
    exit 1
  fi
  case "/$dest/" in */../* | */./* | //*) echo "bad destination in $manifest: $dest" >&2; exit 1 ;; esac
  file="$tmp/download"
  rm -f "$file"
  # https only (also after redirects); file: only so the tests can run without a network.
  curl --fail --silent --show-error --location --proto '=https,file' --proto-redir '=https' \
    --retry 3 --output "$file" "$url"
  actual="$(sha256sum "$file" | cut -d' ' -f1)"
  if [ "$actual" != "$sha" ]; then
    echo "SHA-256 mismatch for $url" >&2
    echo "  expected $sha" >&2
    echo "  got      $actual" >&2
    exit 1
  fi
  target="$cache/$dest"
  mkdir -p "$(dirname "$target")"
  rm -f "$target"
  install -m 0755 "$file" "$target"
  echo "ok $dest ($sha)"
  count=$((count + 1))
done < "$manifest"

[ "$count" -gt 0 ] || { echo "no tools listed in $manifest" >&2; exit 1; }
