// Release notes (plan 15): header template + the CHANGELOG section of one version.
// Usage: node scripts/release-notes.mjs <version> [changelog] [template-header]
//   defaults: CHANGELOG.md, scripts/release-notes-header.md
// Prints the release body on stdout (UTF-8). The header's {{version}} is replaced; the
// section is the body of `## <version> – <date>` up to the next `## ` heading.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const VERSION = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;

const lf = (text) => text.replace(/\r\n/g, "\n");

/** Body of the `## <version>` section, without its heading and surrounding blank lines. */
export function changelogSection(text, version) {
  const lines = lf(text).split("\n");
  const isHeading = (l) => /^## /.test(l);
  const start = lines.findIndex((l) => isHeading(l) && (l === `## ${version}` || l.startsWith(`## ${version} `)));
  if (start < 0) throw new Error(`CHANGELOG has no section "## ${version}"`);
  let end = lines.findIndex((l, i) => i > start && isHeading(l));
  if (end < 0) end = lines.length;
  const body = lines
    .slice(start + 1, end)
    .join("\n")
    .trim();
  if (!body) throw new Error(`CHANGELOG section "## ${version}" is empty`);
  return body;
}

/** The full release body: header with the version filled in, a blank line, the section. */
export function releaseNotes(header, changelog, version) {
  const head = lf(header).replaceAll("{{version}}", version).trimEnd();
  return `${head}\n\n${changelogSection(changelog, version)}\n`;
}

function main() {
  const [version, changelog = "CHANGELOG.md", header = "scripts/release-notes-header.md"] = process.argv.slice(2);
  try {
    if (!version || !VERSION.test(version)) throw new Error(`version ${JSON.stringify(version)} is not MAJOR.MINOR.PATCH`);
    const body = releaseNotes(readFileSync(header, "utf8"), readFileSync(changelog, "utf8"), version);
    process.stdout.write(body);
  } catch (e) {
    console.error(`release notes: ${e.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
