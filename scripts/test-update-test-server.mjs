// Tests for update-test-server.mjs with small dummy files (no build, no keys needed).
// Run: node scripts/test-update-test-server.mjs
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startServer } from "./update-test-server.mjs";

const dir = mkdtempSync(join(tmpdir(), "rak-update-server-"));
let failed = 0;

function check(name, ok, detail = "") {
  if (ok) console.log(`ok   ${name}`);
  else {
    console.log(`FAIL ${name} ${detail}`);
    failed++;
  }
}

const manifest = JSON.stringify({ format: 1, product: "RAK", version: "9.9.9", assets: [] });
const msi = Buffer.from([0, 1, 2, 3, 250, 251, 252, 253]);
writeFileSync(join(dir, "update-manifest.json"), manifest);
writeFileSync(join(dir, "update-manifest.json.sig"), "c2ln\n");
writeFileSync(join(dir, "RAK_9.9.9_x64_de-DE.msi"), msi);

const server = await startServer({ dir, port: 0, quiet: true });
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;
try {
  const r = await fetch(`${base}/repos/rensda/remote-army-knife/releases/latest`);
  check("release JSON answers 200", r.status === 200, `(status ${r.status})`);
  const rel = await r.json();
  check("tag comes from the manifest", rel.tag_name === "v9.9.9", rel.tag_name);
  check(
    "html_url is the GitHub release page",
    rel.html_url === "https://github.com/rensda/remote-army-knife/releases/tag/v9.9.9",
    rel.html_url,
  );
  const names = rel.assets.map((a) => a.name).sort();
  check(
    "every file is an asset",
    JSON.stringify(names) ===
      JSON.stringify(["RAK_9.9.9_x64_de-DE.msi", "update-manifest.json", "update-manifest.json.sig"]),
    JSON.stringify(names),
  );
  const m = rel.assets.find((a) => a.name === "update-manifest.json");
  check(
    "manifest asset has the local download URL",
    m?.browser_download_url === `${base}/download/update-manifest.json`,
    m?.browser_download_url,
  );
  const a = rel.assets.find((x) => x.name === "RAK_9.9.9_x64_de-DE.msi");
  check("asset size is the file size", a?.size === msi.length, String(a?.size));

  const d = await fetch(a.browser_download_url);
  const bytes = Buffer.from(await d.arrayBuffer());
  check("download returns the bytes", d.status === 200 && bytes.equals(msi), `(status ${d.status})`);

  const unknown = await fetch(`${base}/download/nope.msi`);
  check("unknown name is 404", unknown.status === 404, `(status ${unknown.status})`);
  const escape = await fetch(`${base}/download/..%2Fpackage.json`);
  check("path outside the folder is 404", escape.status === 404, `(status ${escape.status})`);
  const other = await fetch(`${base}/repos/someone/else/releases/latest`);
  check("other path is 404", other.status === 404, `(status ${other.status})`);
} catch (e) {
  check("server answers", false, String(e));
} finally {
  server.close();
  rmSync(dir, { recursive: true, force: true });
}

if (failed > 0) {
  console.log(`${failed} update-test-server test(s) failed`);
  process.exit(1);
}
console.log("all update-test-server tests passed");
