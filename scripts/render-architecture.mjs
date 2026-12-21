// Renders docs/architecture/architecture.drawio to docs/architecture/architecture.png.
// Usage: node scripts/render-architecture.mjs
// Needs Playwright with Chromium (not a project dependency; present in Claude Code cloud
// sessions, or `npm i -g playwright && npx playwright install chromium`). The draw.io
// viewer script is downloaded from the jgraph/drawio repository on each run, at a pinned
// commit, and checked against its SHA-256 before it runs in the browser.
// To update the viewer: take the commit of the dev branch
// (`git ls-remote https://github.com/jgraph/drawio refs/heads/dev`), set VIEWER_COMMIT to it,
// download the file from the new VIEWER_URL, set VIEWER_SHA256 to its `sha256sum` and render.
// Alternative without this script: open the .drawio file in draw.io and export it as PNG
// (zoom 200 %, border 20) to the same path.
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const VIEWER_COMMIT = "d2c1132c3aa9419de52377d4e80412d9f55578e0";
const VIEWER_URL = `https://raw.githubusercontent.com/jgraph/drawio/${VIEWER_COMMIT}/src/main/webapp/js/viewer-static.min.js`;
const VIEWER_SHA256 = "8dd349fb22a9f35ce02af231afeb130f014f4fd325b9f2324c090db6892451d5";
const SRC = "docs/architecture/architecture.drawio";
const OUT = "docs/architecture/architecture.png";

const require = createRequire(import.meta.url);
let chromium;
try {
  ({ chromium } = require("playwright"));
} catch {
  console.error("Playwright not found: npm i -g playwright && npx playwright install chromium");
  process.exit(1);
}

const res = await fetch(VIEWER_URL);
if (!res.ok) throw new Error(`viewer download failed: HTTP ${res.status}`);
const bytes = Buffer.from(await res.arrayBuffer());
const sha256 = createHash("sha256").update(bytes).digest("hex");
if (sha256 !== VIEWER_SHA256) {
  console.error(
    `draw.io viewer: SHA-256 mismatch for ${VIEWER_URL}\n  expected ${VIEWER_SHA256}\n  got      ${sha256}\n` +
      "The file was not used. To move to a newer viewer, update VIEWER_COMMIT and VIEWER_SHA256 " +
      "together (see the comment at the top of this script).",
  );
  process.exit(1);
}
const viewer = join(mkdtempSync(join(tmpdir(), "drawio-")), "viewer.js");
writeFileSync(viewer, bytes);

const xml = readFileSync(SRC, "utf8");
const browser = await chromium.launch();
try {
  const page = await browser.newPage({ deviceScaleFactor: 2, viewport: { width: 1400, height: 1100 } });
  await page.setContent('<html><body style="margin:0;background:#fff"><div id="d"></div></body></html>');
  await page.addScriptTag({ path: viewer });
  await page.evaluate((xml) => {
    // eslint-disable-next-line no-undef -- runs in the page, where `document` exists
    const div = document.getElementById("d");
    div.className = "mxgraph";
    div.setAttribute("data-mxgraph", JSON.stringify({ xml, toolbar: "", nav: false, resize: true, border: 20 }));
    globalThis.GraphViewer.processElements();
  }, xml);
  const svg = await page.waitForSelector("#d svg");
  await page.waitForTimeout(1000);
  await svg.screenshot({ path: OUT });
  console.log(`wrote ${OUT}`);
} finally {
  await browser.close();
}
