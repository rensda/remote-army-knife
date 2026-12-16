// Renders docs/architecture/architecture.drawio to docs/architecture/architecture.png.
// Usage: node scripts/render-architecture.mjs
// Needs Playwright with Chromium (not a project dependency; present in Claude Code cloud
// sessions, or `npm i -g playwright && npx playwright install chromium`). The draw.io
// viewer script is downloaded from the jgraph/drawio repository on each run.
// Alternative without this script: open the .drawio file in draw.io and export it as PNG
// (zoom 200 %, border 20) to the same path.
import { createRequire } from "node:module";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const VIEWER_URL = "https://raw.githubusercontent.com/jgraph/drawio/dev/src/main/webapp/js/viewer-static.min.js";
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
const viewer = join(mkdtempSync(join(tmpdir(), "drawio-")), "viewer.js");
writeFileSync(viewer, await res.text());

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
