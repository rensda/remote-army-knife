#!/usr/bin/env bash
# Installs the pinned CI tools with `cargo install --locked`; skips one already at the exact version.
# Usage: bash scripts/install-ci-tools.sh <tool...>
set -euo pipefail

# bash 3.2 (macOS /bin/bash) has no associative arrays, so a function instead.
pinned_version() {
  case "$1" in
    tauri-cli) echo 2.13.0 ;;
    cargo-audit) echo 0.23.0 ;;
    cargo-deny) echo 0.22.2 ;;
    cargo-cyclonedx) echo 0.5.10 ;;
    *) echo "" ;;
  esac
}
KNOWN="tauri-cli cargo-audit cargo-deny cargo-cyclonedx"

if [ "$#" -eq 0 ]; then
  echo "usage: $0 <tool...>  (known: $KNOWN)" >&2
  exit 2
fi

for tool in "$@"; do
  version="$(pinned_version "$tool")"
  if [ -z "$version" ]; then
    echo "unknown tool: $tool (known: $KNOWN)" >&2
    exit 2
  fi
  # `cargo install --list` prints `<crate> v<version>:` for every installed crate.
  if cargo install --list | grep -qx "$tool v$version:"; then
    echo "$tool $version already installed"
  else
    echo "installing $tool $version"
    cargo install --locked "$tool" --version "=$version"
  fi
done
