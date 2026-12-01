// Local stand-in for the GitHub API, for the manual acceptance of the updater with a test
// build (cargo feature `update-test`). Never used by release builds.
//
//   node scripts/update-test-server.mjs --dir <folder> [--port 8787]
//
// GET /repos/rensda/remote-army-knife/releases/latest
//     Release JSON built from <folder> on every request: tag = "v" + version from
//     <folder>/update-manifest.json, one asset per file in <folder>,
//     browser_download_url = http://127.0.0.1:<port>/download/<name>,
//     html_url = https://github.com/rensda/remote-army-knife/releases/tag/<tag>
//     (RAK opens only github.com pages, so the release page stays the real one).
// GET /download/<name>
//     The bytes of <folder>/<name>; only plain files directly in <folder>, else 404.
//
// Listens on 127.0.0.1 only.
import { createServer } from "node:http";
import { createReadStream, readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const RELEASE_PATH = "/repos/rensda/remote-army-knife/releases/latest";
const PAGE = "https://github.com/rensda/remote-army-knife/releases/tag/";

/** Plain files directly in `dir`, by name. */
function files(dir) {
  return readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => e.name)
    .sort();
}

function releaseJson(dir, port) {
  const manifest = JSON.parse(readFileSync(join(dir, "update-manifest.json"), "utf8"));
  const tag = `v${manifest.version}`;
  return {
    tag_name: tag,
    name: `RAK ${manifest.version} (local test server)`,
    html_url: PAGE + tag,
    draft: false,
    prerelease: false,
    assets: files(dir).map((name) => ({
      name,
      size: statSync(join(dir, name)).size,
      browser_download_url: `http://127.0.0.1:${port}/download/${encodeURIComponent(name)}`,
    })),
  };
}

function send(res, status, type, body) {
  res.writeHead(status, { "Content-Type": type, "Content-Length": Buffer.byteLength(body) });
  res.end(body);
}

/** Start the server; resolves once it listens. `port: 0` picks a free port. */
export function startServer({ dir, port = 8787, quiet = false }) {
  const root = resolve(dir);
  const log = quiet ? () => {} : (...a) => console.log(...a);
  const server = createServer((req, res) => {
    const actual = server.address().port;
    const path = (req.url ?? "/").split("?")[0];
    log(`${req.method} ${path}`);
    if (req.method !== "GET") return send(res, 405, "text/plain", "method not allowed\n");
    try {
      if (path === RELEASE_PATH) {
        return send(res, 200, "application/json", JSON.stringify(releaseJson(root, actual), null, 2));
      }
      if (path.startsWith("/download/")) {
        let name;
        try {
          name = decodeURIComponent(path.slice("/download/".length));
        } catch {
          return send(res, 404, "text/plain", "not found\n");
        }
        // Only names that are listed: no separators, no "..", nothing outside the folder.
        if (!files(root).includes(name)) return send(res, 404, "text/plain", "not found\n");
        const file = join(root, name);
        res.writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Length": statSync(file).size,
        });
        return createReadStream(file).pipe(res);
      }
    } catch (e) {
      return send(res, 500, "text/plain", `${e}\n`);
    }
    return send(res, 404, "text/plain", "not found\n");
  });
  return new Promise((ok, fail) => {
    server.once("error", fail);
    server.listen(port, "127.0.0.1", () => ok(server));
  });
}

function args(argv) {
  const out = { port: 8787 };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--dir") out.dir = argv[++i];
    else if (argv[i] === "--port") out.port = Number(argv[++i]);
    else throw new Error(`unknown argument: ${argv[i]}`);
  }
  if (!out.dir || !Number.isInteger(out.port)) {
    throw new Error("usage: node scripts/update-test-server.mjs --dir <folder> [--port 8787]");
  }
  return out;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  let a;
  try {
    a = args(process.argv.slice(2));
  } catch (e) {
    console.error(e.message);
    process.exit(2);
  }
  const server = await startServer(a);
  const port = server.address().port;
  console.log(`serving ${resolve(a.dir)}`);
  console.log(`release JSON: http://127.0.0.1:${port}${RELEASE_PATH}`);
  console.log(`test build:   RAK_UPDATE_TEST_URL=http://127.0.0.1:${port}/repos/rensda/remote-army-knife`);
}
