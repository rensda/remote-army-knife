# Building

Windows requirements: Rust (MSVC toolchain), Node.js ≥ 22, Visual Studio C++ Build Tools, and

```powershell
cargo install --locked tauri-cli --version 2.13.0
cargo install --locked cargo-audit --version 0.23.0
cargo install --locked cargo-deny --version 0.22.2
cargo install --locked cargo-cyclonedx --version 0.5.10
```

`rust-toolchain.toml` pins Rust 1.100.1; rustup downloads it on the first cargo call. For the
versions CI uses, see [Releasing (maintainers)](releasing.md).

Then:

```powershell
npm install
npm run dev       # run the app
npm run check     # formatting, lint, all tests, smoke fuzzing, licences, advisories, clippy, type check
```

A release is built on a PC only in an emergency (see [Releasing](releasing.md#emergency-local-build)):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release.ps1               # x64: MSI x5, portable ZIP, SBOMs, SHA256SUMS -> dist-release\<version>\
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release.ps1 -Arch arm64   # -> dist-release\<version>-arm64\
```

Start the release scripts directly on every system, not with `npm run release`: `npm run` looks for
commands in `node_modules/.bin` first, so a package installed earlier could answer in place of the lock
file check.

On an x64 PC the ARM64 version is a cross-build. It needs the Visual Studio Build Tools components
"MSVC ARM64 build tools" and "C++ Clang Compiler for Windows" (the script finds clang through
`vswhere`), and `rustup target add aarch64-pc-windows-msvc`. On a Windows 11 ARM64 PC it builds
natively.

## macOS

Requirements: Xcode Command Line Tools (`xcode-select --install`), Rust with the Apple Silicon
target, Node.js ≥ 22, and the same cargo tools as above:

```sh
rustup target add aarch64-apple-darwin
cargo install --locked tauri-cli --version 2.13.0
cargo install --locked cargo-audit --version 0.23.0
cargo install --locked cargo-deny --version 0.22.2
cargo install --locked cargo-cyclonedx --version 0.5.10
npm install
npm run dev                     # run the app
npm run check                   # formatting, lint, all tests, licences, advisories, clippy, type check
bash scripts/release-macos.sh   # emergency only: arm64 DMG, SBOM, SHA256SUMS-macos.txt -> dist-release/<version>-macos/
```

`release-macos.sh` builds `RAK_<version>_arm64.dmg` for Apple Silicon only and prints the line
`DMG SHA-256: <hash>  RAK_<version>_arm64.dmg`.

## Linux

Requirements on Ubuntu/Debian: `bash scripts/install-linux-deps.sh` (WebKitGTK 4.1, GTK 3, librsvg,
libudev and the other packages CI uses), Rust, Node.js ≥ 22 and the same cargo tools as above.

```sh
bash scripts/install-linux-deps.sh
npm install
npm run dev                    # run the app
npm run check                  # formatting, lint, all tests, licences, advisories, clippy, type check
bash scripts/release-linux.sh  # emergency only: .deb, AppImage, SBOM, SHA256SUMS-linux.txt -> dist-release/<version>-linux/
```

The design and the manual acceptance list are in
[`docs/superpowers/specs/2026-12-16-22-linux-design.md`](../superpowers/specs/2026-12-16-22-linux-design.md).
