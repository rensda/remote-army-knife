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
    cargo-llvm-cov) echo 0.9.4 ;;
    cargo-fuzz) echo 0.13.2 ;;
    *) echo "" ;;
  esac
}
KNOWN="tauri-cli cargo-audit cargo-deny cargo-cyclonedx cargo-llvm-cov cargo-fuzz"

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
  # Decide by what actually runs, not by cargo's install records: a restored ~/.cargo/bin cache
  # has the binaries but not necessarily .crates.toml, and `cargo install` would then refuse
  # to overwrite them. Missing or a different version -> install (--force over a stale binary).
  sub="${tool#cargo-}"
  [ "$tool" = tauri-cli ] && sub=tauri
  found="$(cargo "$sub" --version 2>/dev/null || true)"
  if [ -z "$found" ]; then
    echo "installing $tool $version"
    cargo install --locked "$tool" --version "=$version"
  elif echo "$found" | grep -Eq "(^|[^0-9.])$version([^0-9.]|\$)"; then
    echo "$tool $version already installed"
  else
    echo "replacing $tool ($found) with $version"
    cargo install --locked --force "$tool" --version "=$version"
  fi
done
