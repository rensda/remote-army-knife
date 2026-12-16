#!/usr/bin/env bash
# Installs the system packages RAK needs to build and test on Ubuntu/Debian (CI and release):
# WebKitGTK 4.1 and GTK 3 for Tauri, librsvg for the icons, libudev for the serial port list,
# dbus-daemon for the logind test, and file/xdg-utils for the AppImage bundler.
# Usage: bash scripts/install-linux-deps.sh   (runs apt-get through sudo when not root)
set -euo pipefail
packages=(
  build-essential
  pkg-config
  file
  xdg-utils
  dbus
  libwebkit2gtk-4.1-dev
  libgtk-3-dev
  librsvg2-dev
  libudev-dev
)
sudo_cmd=()
[ "$(id -u)" -eq 0 ] || sudo_cmd=(sudo)
export DEBIAN_FRONTEND=noninteractive
"${sudo_cmd[@]}" apt-get update
"${sudo_cmd[@]}" apt-get install -y --no-install-recommends "${packages[@]}"
