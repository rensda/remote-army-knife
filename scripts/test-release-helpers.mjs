// Tests for scripts/release-guard.mjs and scripts/release-notes.mjs. Plain Node asserts.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { checkVersion, cargoWorkspaceVersion } from "./release-guard.mjs";
import { changelogSection, releaseNotes } from "./release-notes.mjs";

const CHANGELOG = `# Changelog

## 1.5.10 – 2027-01-01

Not this one.

## 1.5.1 – 2026-12-02

Intro line.

### Updates

- First point.
- Second point.

> **Coming from 1.4:** a quoted note.

## 1.5.0 – 2026-12-02

Older text.

### Sidebar

- Old point.
`;

const tests = {
  release_guard_accepts_matching_tag() {
    assert.equal(checkVersion("v1.5.1", "1.5.1", "1.5.1"), null);
  },
  release_guard_rejects_version_mismatch() {
    const msg = checkVersion("v1.6.0", "1.5.1", "1.5.1");
    assert.equal(typeof msg, "string");
    assert.ok(msg.includes("v1.6.0"), msg);
    assert.ok(msg.includes("1.5.1"), msg);
  },
  release_guard_rejects_cargo_mismatch() {
    const msg = checkVersion("v1.5.1", "1.5.1", "1.5.0");
    assert.equal(typeof msg, "string");
    assert.ok(msg.includes("Cargo.toml"), msg);
    assert.ok(msg.includes("1.5.0"), msg);
  },
  release_guard_rejects_malformed_tag() {
    for (const tag of ["1.5.1", "v1.5", "v1.5.1-rc1", "v1.5.1\n", "v01.5.1x", "", "v1.5.1 "]) {
      assert.equal(typeof checkVersion(tag, "1.5.1", "1.5.1"), "string", JSON.stringify(tag));
    }
  },
  release_guard_reads_workspace_package_version() {
    const toml = `[workspace]\nmembers = ["a"]\n\n[workspace.package]\nedition = "2021"\nversion = "1.5.1"\n\n[workspace.dependencies]\nversion = "9.9.9"\n`;
    assert.equal(cargoWorkspaceVersion(toml), "1.5.1");
    assert.equal(cargoWorkspaceVersion(toml.replaceAll("\n", "\r\n")), "1.5.1");
    assert.throws(() => cargoWorkspaceVersion(`[package]\nversion = "1.0.0"\n`));
  },
  release_notes_extracts_one_section() {
    const s = changelogSection(CHANGELOG, "1.5.1");
    assert.equal(s, "Intro line.\n\n### Updates\n\n- First point.\n- Second point.\n\n> **Coming from 1.4:** a quoted note.");
    assert.ok(!s.includes("## 1.5.0"));
    assert.ok(!s.includes("Not this one"));
  },
  release_notes_handles_crlf_and_last_section() {
    const s = changelogSection(CHANGELOG.replaceAll("\n", "\r\n"), "1.5.0");
    assert.equal(s, "Older text.\n\n### Sidebar\n\n- Old point.");
  },
  release_notes_throws_for_missing_version() {
    assert.throws(() => changelogSection(CHANGELOG, "1.6.0"), /1\.6\.0/);
    assert.throws(() => changelogSection(CHANGELOG, "1.5"), /1\.5/);
  },
  release_notes_substitutes_version_in_header() {
    const body = releaseNotes("**RAK {{version}}**\n\n`RAK_{{version}}.msi`\n", CHANGELOG, "1.5.1");
    assert.ok(body.startsWith("**RAK 1.5.1**\n\n`RAK_1.5.1.msi`\n\nIntro line.\n"), body);
    assert.ok(!body.includes("{{"), body);
    assert.ok(body.endsWith("a quoted note.\n"), body);
  },
  release_notes_header_names_every_release_file() {
    const header = readFileSync(new URL("./release-notes-header.md", import.meta.url), "utf8");
    for (const name of [
      "RAK_{{version}}_x64_de-DE.msi",
      "RAK_{{version}}_x64_portable.zip",
      "SHA256SUMS.txt",
      "RAK_{{version}}_arm64_de-DE.msi",
      "RAK_{{version}}_arm64_portable.zip",
      "SHA256SUMS-arm64.txt",
      "RAK_{{version}}_arm64.dmg",
      "SHA256SUMS-macos.txt",
      "sbom-rust-macos.cdx.json",
      "RAK_{{version}}_x64.AppImage",
      "RAK_{{version}}_x64.deb",
      "SHA256SUMS-linux.txt",
      "sbom-rust-linux.cdx.json",
    ]) {
      assert.ok(header.includes(`\`${name}\``), name);
    }
  },
};

let failed = 0;
for (const [name, fn] of Object.entries(tests)) {
  try {
    fn();
    console.log(`ok   ${name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL ${name}\n${e.message}`);
  }
}
process.exit(failed ? 1 : 0);
