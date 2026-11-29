// Writes docs/translations.html: every text key with its five translations side by
// side, for review by native speakers (spec 10). Run: node scripts/translations-table.mjs
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const langs = ["en", "de", "fr", "es", "it"];
const names = { en: "English", de: "Deutsch", fr: "Français", es: "Español", it: "Italiano" };
const data = Object.fromEntries(
  langs.map((l) => [l, JSON.parse(fs.readFileSync(path.join(root, "src/locales", `${l}.json`), "utf8"))]),
);

const flat = (o, prefix = "") =>
  Object.entries(o).flatMap(([k, v]) => (typeof v === "string" ? [[prefix + k, v]] : flat(v, `${prefix}${k}.`)));
const maps = Object.fromEntries(langs.map((l) => [l, new Map(flat(data[l]))]));
const keys = [...maps.en.keys()];
const esc = (s) =>
  String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);

const rows = keys
  .map((k) => {
    const cells = langs.map((l) => `<td lang="${l}">${esc(maps[l].get(k)).replace(/\n/g, "<br>")}</td>`).join("");
    return `<tr><th scope="row"><code>${esc(k)}</code></th>${cells}</tr>`;
  })
  .join("\n");

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RAK translations</title>
<style>
  :root { color-scheme: light dark; --line: #d0d4da; --head: #f3f4f6; }
  @media (prefers-color-scheme: dark) { :root { --line: #3a3f47; --head: #1f2329; } }
  body { font: 14px/1.5 system-ui, sans-serif; margin: 16px; background: Canvas; color: CanvasText; }
  p { max-width: 70ch; }
  table { border-collapse: collapse; width: 100%; }
  th, td { border: 1px solid var(--line); padding: 6px 8px; vertical-align: top; text-align: left; }
  thead th { position: sticky; top: 0; background: var(--head); }
  tbody th { font-weight: normal; white-space: nowrap; }
  code { font-size: 12px; }
</style>
</head>
<body>
<h1>RAK – Remote Army Knife: translations</h1>
<p>${keys.length} texts in five languages. Please check each column in your language: wrong words,
unnatural phrasing, inconsistent terms. Placeholders like <code>{{name}}</code> must stay as they are.
Send corrections as "key: new text".</p>
<table>
<thead><tr><th scope="col">Key</th>${langs.map((l) => `<th scope="col">${names[l]}</th>`).join("")}</tr></thead>
<tbody>
${rows}
</tbody>
</table>
</body>
</html>
`;
fs.writeFileSync(path.join(root, "docs/translations.html"), html, "utf8");
console.log(`docs/translations.html: ${keys.length} keys`);
