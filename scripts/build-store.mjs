#!/usr/bin/env node
/**
 * Sillage Extension Store static generator & Ed25519 signer.
 *
 * Produces:
 *   dist/v1/index.json        (Ed25519-signed sillage-marketplace-v1 catalog)
 *   dist/v1/revocations.json  (Ed25519-signed sillage-revocation-v1 feed)
 *   dist/v1/root.pub          (32-byte raw Ed25519 root public key in hex)
 *   dist/v1/packages/*.sillage-plugin
 *   dist/index.html           (Searchable static web portal)
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const CATALOG_PATH = path.join(ROOT, "catalog", "extensions.json");
const REVOCATIONS_PATH = path.join(ROOT, "revocations.json");
const PACKAGES_DIR = path.join(ROOT, "packages");
const DIST_DIR = path.join(ROOT, "dist");

const MARKETPLACE_DOMAIN_PREFIX = "sillage-marketplace-v1";
const REVOCATION_DOMAIN_PREFIX = "sillage-revocation-v1";
const MAX_MARKETPLACE_INDEX_BYTES = 256 * 1024;
const MAX_MARKETPLACE_ENTRIES = 256;
const MAX_REVOCATION_FEED_BYTES = 64 * 1024;

function parseArgs(argv) {
  let checkOnly = false;
  let keyPath = null;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--check-only") {
      checkOnly = true;
    } else if (argv[i] === "--key" && argv[i + 1]) {
      keyPath = argv[++i];
    } else {
      throw new Error(`Unknown argument: ${argv[i]}`);
    }
  }
  return { checkOnly, keyPath };
}

function loadSigningKey(keyPath) {
  const pem = keyPath
    ? fs.readFileSync(keyPath, "utf8")
    : process.env.STORE_ROOT_KEY_PEM;
  if (!pem || !pem.trim()) {
    throw new Error(
      "Missing signing key. Set STORE_ROOT_KEY_PEM or pass --key <path>, or use --check-only."
    );
  }
  const privateKey = crypto.createPrivateKey(pem);
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`Expected Ed25519 private key, got ${privateKey.asymmetricKeyType}`);
  }
  const pubDer = crypto.createPublicKey(privateKey).export({ type: "spki", format: "der" });
  const pubHex = pubDer.subarray(pubDer.length - 32).toString("hex");
  return { privateKey, pubHex };
}

function assertHex32(value, label) {
  if (typeof value !== "string" || !/^[0-9a-fA-F]{64}$/.test(value)) {
    throw new Error(`Invalid ${label}: expected 64 hex chars`);
  }
  return value.toLowerCase();
}

function assertPlainText(value, maxBytes, label) {
  if (
    typeof value !== "string" ||
    !value.trim() ||
    Buffer.byteLength(value, "utf8") > maxBytes ||
    /[\x00-\x1f\x7f]/.test(value)
  ) {
    throw new Error(`Invalid ${label}`);
  }
  return value;
}

function assertPluginId(id) {
  if (typeof id !== "string" || id.length === 0 || id.length > 48 || !/^[A-Za-z0-9_-]+$/.test(id)) {
    throw new Error(`Invalid plugin id: ${id}`);
  }
  return id;
}

function writeField(chunks, label, value) {
  const buf = Buffer.from(value, "utf8");
  chunks.push(Buffer.from(`${label}:${buf.length}:`, "utf8"));
  chunks.push(buf);
  chunks.push(Buffer.from("\n", "utf8"));
}

function canonicalMarketplacePayload(epoch, entries) {
  const chunks = [
    Buffer.from(`${MARKETPLACE_DOMAIN_PREFIX}\n`, "utf8"),
    Buffer.from(`epoch:${epoch}\n`, "utf8"),
    Buffer.from(`entries:${entries.length}\n`, "utf8"),
  ];
  for (const e of entries) {
    writeField(chunks, "id", e.id);
    writeField(chunks, "name", e.name);
    writeField(chunks, "summary", e.summary);
    writeField(chunks, "publisher", e.publisher);
    writeField(chunks, "publisher_key", e.publisher_key);
    chunks.push(Buffer.from(`sequence:${e.sequence}\n`, "utf8"));
    writeField(chunks, "sha256", e.sha256);
    writeField(chunks, "url", e.url);
  }
  return Buffer.concat(chunks);
}

function canonicalRevocationPayload(epoch, checksums, publisherKeys) {
  const chunks = [
    Buffer.from(`${REVOCATION_DOMAIN_PREFIX}\n`, "utf8"),
    Buffer.from(`epoch:${epoch}\n`, "utf8"),
    Buffer.from(`checksums:${checksums.length}\n`, "utf8"),
  ];
  for (const c of checksums) {
    chunks.push(Buffer.from(`${c}\n`, "utf8"));
  }
  chunks.push(Buffer.from(`publisher_keys:${publisherKeys.length}\n`, "utf8"));
  for (const k of publisherKeys) {
    chunks.push(Buffer.from(`${k}\n`, "utf8"));
  }
  return Buffer.concat(chunks);
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function renderHtml({ catalogEpoch, revocationsEpoch, rootPubHex, baseUrl, uiEntries }) {
  const categories = ["All", ...Array.from(new Set(uiEntries.map((e) => e.category))).sort()];
  const dataJson = JSON.stringify(uiEntries).replaceAll("<", "\\u003c");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sillage Extension Store</title>
  <style>
    :root {
      --bg: #0c0d10;
      --surface: #14161c;
      --surface-hover: #1b1e27;
      --border: #262a36;
      --text: #eef0f6;
      --muted: #939bb0;
      --accent: #6c8cff;
      --accent-soft: rgba(108, 140, 255, 0.14);
      --green: #4ad295;
      --amber: #f3b550;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--sans);
      background: radial-gradient(circle at top center, #151926 0%, var(--bg) 52%);
      color: var(--text);
      min-height: 100vh;
    }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .wrap { max-width: 1100px; margin: 0 auto; padding: 36px 20px 72px; }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-end;
      gap: 16px;
      margin-bottom: 28px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 22px;
    }
    .brand h1 { margin: 0 0 6px; font-size: 28px; letter-spacing: -0.02em; }
    .brand p { margin: 0; color: var(--muted); font-size: 14px; }
    .trust-badges { display: flex; flex-wrap: wrap; gap: 8px; font-size: 12px; }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 5px 10px;
      border-radius: 999px;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--muted);
    }
    .badge strong { color: var(--text); font-weight: 600; }
    .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--green); }
    .controls {
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      margin-bottom: 22px;
      align-items: center;
    }
    .search {
      flex: 1 1 280px;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text);
      border-radius: 10px;
      padding: 11px 14px;
      font-size: 15px;
      outline: none;
    }
    .search:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
    .cats { display: flex; flex-wrap: wrap; gap: 6px; }
    .cat {
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--muted);
      border-radius: 8px;
      padding: 7px 12px;
      font-size: 13px;
      cursor: pointer;
    }
    .cat.active, .cat:hover {
      background: var(--accent-soft);
      border-color: var(--accent);
      color: var(--text);
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(310px, 1fr));
      gap: 14px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 10px;
      transition: border-color 0.12s, background 0.12s;
    }
    .card:hover { background: var(--surface-hover); border-color: #363c4f; }
    .card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; }
    .card h2 { margin: 0; font-size: 16px; }
    .cat-tag {
      font-size: 11px;
      padding: 3px 8px;
      border-radius: 999px;
      background: var(--accent-soft);
      color: var(--accent);
      white-space: nowrap;
    }
    .summary { margin: 0; font-size: 13.5px; color: var(--muted); line-height: 1.45; flex: 1; }
    .perms { display: flex; flex-wrap: wrap; gap: 5px; }
    .perm {
      font-family: var(--mono);
      font-size: 11px;
      padding: 2px 7px;
      border-radius: 6px;
      background: rgba(255,255,255,0.04);
      border: 1px solid var(--border);
      color: var(--muted);
    }
    .perm.net { color: var(--amber); border-color: rgba(243, 181, 80, 0.35); }
    .meta {
      display: flex;
      justify-content: space-between;
      font-size: 12px;
      color: var(--muted);
      border-top: 1px solid var(--border);
      padding-top: 10px;
    }
    .actions { display: flex; gap: 8px; }
    .btn {
      flex: 1;
      text-align: center;
      padding: 8px 10px;
      border-radius: 8px;
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
      border: 1px solid var(--border);
      background: transparent;
      color: var(--text);
    }
    .btn.primary { background: var(--accent); border-color: var(--accent); color: #0a0c12; font-weight: 600; }
    .btn:hover { opacity: 0.92; text-decoration: none; }
    .footer {
      margin-top: 40px;
      padding-top: 20px;
      border-top: 1px solid var(--border);
      color: var(--muted);
      font-size: 12.5px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    code {
      font-family: var(--mono);
      font-size: 12px;
      background: var(--surface);
      padding: 2px 6px;
      border-radius: 5px;
      border: 1px solid var(--border);
      color: var(--text);
      word-break: break-all;
    }
    .empty { color: var(--muted); text-align: center; padding: 48px 0; grid-column: 1 / -1; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>Sillage Extension Store</h1>
        <p>Ed25519-signed, sandboxed extensions for Sillage. Verified before install.</p>
      </div>
      <div class="trust-badges">
        <span class="badge"><span class="dot"></span>Catalog epoch <strong>#${catalogEpoch}</strong></span>
        <span class="badge">Revocations <strong>#${revocationsEpoch}</strong></span>
        <span class="badge">Extensions <strong>${uiEntries.length}</strong></span>
      </div>
    </header>

    <div class="controls">
      <input id="q" class="search" type="search" placeholder="Search extensions, publishers, or permissions..." autocomplete="off" />
      <div class="cats" id="cats">
        ${categories.map((c, i) => `<button class="cat${i === 0 ? " active" : ""}" data-cat="${escapeHtml(c)}">${escapeHtml(c)}</button>`).join("")}
      </div>
    </div>

    <div class="grid" id="grid"></div>

    <div class="footer">
      <div><strong>Signed Endpoints:</strong>
        <a href="v1/index.json">v1/index.json</a> ·
        <a href="v1/revocations.json">v1/revocations.json</a> ·
        <a href="v1/root.pub">v1/root.pub</a> ·
        <a href="https://github.com/brio-labs/sillage-store">Submit an extension (PR)</a>
      </div>
      <div><strong>Pinned Root Ed25519 Public Key:</strong> <code>${escapeHtml(rootPubHex)}</code></div>
      <div><strong>Store Base URL:</strong> <code>${escapeHtml(baseUrl)}</code></div>
    </div>
  </div>

  <script>
    const EXTENSIONS = ${dataJson};
    let activeCat = "All";
    const grid = document.getElementById("grid");
    const qInput = document.getElementById("q");

    function esc(s) {
      return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
    }

    function fmtBytes(n) {
      return n >= 1024 ? (n / 1024).toFixed(1) + " KiB" : n + " B";
    }

    function render() {
      const q = qInput.value.trim().toLowerCase();
      const filtered = EXTENSIONS.filter((e) => {
        if (activeCat !== "All" && e.category !== activeCat) return false;
        if (!q) return true;
        return (
          e.id.toLowerCase().includes(q) ||
          e.name.toLowerCase().includes(q) ||
          e.summary.toLowerCase().includes(q) ||
          e.publisher.toLowerCase().includes(q) ||
          e.permissions.some((p) => p.toLowerCase().includes(q))
        );
      });

      if (!filtered.length) {
        grid.innerHTML = '<div class="empty">No extensions match your search.</div>';
        return;
      }

      grid.innerHTML = filtered.map((e) => {
        const perms = e.permissions.map((p) => {
          const cls = (p.startsWith("network") || p.startsWith("browser") || p.startsWith("github")) ? "perm net" : "perm";
          return '<span class="' + cls + '">' + esc(p) + '</span>';
        }).join("");
        return \`
          <article class="card">
            <div class="card-head">
              <h2>\${esc(e.name)}</h2>
              <span class="cat-tag">\${esc(e.category)}</span>
            </div>
            <p class="summary">\${esc(e.summary)}</p>
            <div class="perms">\${perms}</div>
            <div class="meta">
              <span>by <strong>\${esc(e.publisher)}</strong> · seq #\${e.sequence}</span>
              <span>\${fmtBytes(e.size_bytes)}</span>
            </div>
            <div class="actions">
              <a class="btn primary" href="v1/packages/\${esc(e.package)}">Download .sillage-plugin</a>
              <button class="btn" data-sha="\${esc(e.sha256)}" onclick="copySha(this)">Copy SHA-256</button>
            </div>
          </article>
        \`;
      }).join("");
    }

    window.copySha = async (btn) => {
      const sha = btn.getAttribute("data-sha");
      try {
        await navigator.clipboard.writeText(sha);
        const orig = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => (btn.textContent = orig), 1400);
      } catch {
        prompt("SHA-256:", sha);
      }
    };

    document.getElementById("cats").addEventListener("click", (ev) => {
      const btn = ev.target.closest(".cat");
      if (!btn) return;
      activeCat = btn.getAttribute("data-cat");
      document.querySelectorAll(".cat").forEach((b) => b.classList.toggle("active", b === btn));
      render();
    });
    qInput.addEventListener("input", render);
    render();
  </script>
</body>
</html>
`;
}

function main() {
  const { checkOnly, keyPath } = parseArgs(process.argv.slice(2));
  const catalogSrc = JSON.parse(fs.readFileSync(CATALOG_PATH, "utf8"));
  const revSrc = JSON.parse(fs.readFileSync(REVOCATIONS_PATH, "utf8"));

  if (!Number.isInteger(catalogSrc.epoch) || catalogSrc.epoch < 1) {
    throw new Error("catalog.epoch must be an integer >= 1");
  }
  if (typeof catalogSrc.base_url !== "string" || !catalogSrc.base_url.startsWith("https://")) {
    throw new Error("catalog.base_url must be an https:// URL");
  }
  const baseUrl = catalogSrc.base_url.replace(/\/+$/, "");

  if (!Array.isArray(catalogSrc.extensions) || catalogSrc.extensions.length > MAX_MARKETPLACE_ENTRIES) {
    throw new Error(`extensions must be an array of at most ${MAX_MARKETPLACE_ENTRIES} entries`);
  }

  const seenIds = new Set();
  const entries = [];
  const uiEntries = [];

  for (const ext of catalogSrc.extensions) {
    const id = assertPluginId(ext.id);
    if (seenIds.has(id)) throw new Error(`Duplicate extension id: ${id}`);
    seenIds.add(id);

    const name = assertPlainText(ext.name, 64, `${id}.name`);
    const summary = assertPlainText(ext.summary, 256, `${id}.summary`);
    const publisher = assertPlainText(ext.publisher, 64, `${id}.publisher`);
    const publisher_key = assertHex32(ext.publisher_key, `${id}.publisher_key`);
    if (!Number.isInteger(ext.sequence) || ext.sequence < 1) {
      throw new Error(`Invalid sequence for ${id}`);
    }
    if (typeof ext.package !== "string" || !/^[A-Za-z0-9._-]+\.sillage-plugin$/.test(ext.package)) {
      throw new Error(`Invalid package filename for ${id}`);
    }
    const pkgPath = path.join(PACKAGES_DIR, ext.package);
    if (!fs.existsSync(pkgPath)) {
      throw new Error(`Missing package file: ${pkgPath}`);
    }
    const pkgBytes = fs.readFileSync(pkgPath);
    const sha256 = crypto.createHash("sha256").update(pkgBytes).digest("hex");
    const url = `${baseUrl}/packages/${ext.package}`;
    if (Buffer.byteLength(url, "utf8") > 512) {
      throw new Error(`Package URL exceeds 512 bytes for ${id}`);
    }

    entries.push({
      id,
      name,
      summary,
      publisher,
      publisher_key,
      sequence: ext.sequence,
      sha256,
      url,
    });
    uiEntries.push({
      id,
      name,
      summary,
      category: ext.category || "Utilities",
      publisher,
      publisher_key,
      sequence: ext.sequence,
      package: ext.package,
      sha256,
      size_bytes: pkgBytes.length,
      permissions: Array.isArray(ext.permissions) ? ext.permissions : [],
    });
  }

  // Sort entries by id ascending (matches Rust BTreeMap ordering in marketplace.rs)
  entries.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  uiEntries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  if (!Number.isInteger(revSrc.epoch) || revSrc.epoch < 1) {
    throw new Error("revocations.epoch must be an integer >= 1");
  }
  const revokedChecksums = Array.from(
    new Set((revSrc.revoked_checksums || []).map((c) => assertHex32(c, "revoked_checksum")))
  ).sort();
  const revokedPublisherKeys = Array.from(
    new Set((revSrc.revoked_publisher_keys || []).map((k) => assertHex32(k, "revoked_publisher_key")))
  ).sort();

  if (checkOnly) {
    console.log(
      `Check passed: ${entries.length} extensions (epoch ${catalogSrc.epoch}), ` +
        `${revokedChecksums.length} revoked checksums, ${revokedPublisherKeys.length} revoked keys.`
    );
    return;
  }

  const { privateKey, pubHex } = loadSigningKey(keyPath);

  const indexPayload = canonicalMarketplacePayload(catalogSrc.epoch, entries);
  const indexSig = crypto.sign(null, indexPayload, privateKey).toString("hex");
  const indexJson = JSON.stringify({
    epoch: catalogSrc.epoch,
    entries,
    signature: indexSig,
  });
  if (Buffer.byteLength(indexJson, "utf8") > MAX_MARKETPLACE_INDEX_BYTES) {
    throw new Error("Signed index.json exceeds 256 KiB limit");
  }

  const revPayload = canonicalRevocationPayload(
    revSrc.epoch,
    revokedChecksums,
    revokedPublisherKeys
  );
  const revSig = crypto.sign(null, revPayload, privateKey).toString("hex");
  const revJson = JSON.stringify({
    epoch: revSrc.epoch,
    revoked_checksums: revokedChecksums,
    revoked_publisher_keys: revokedPublisherKeys,
    signature: revSig,
  });
  if (Buffer.byteLength(revJson, "utf8") > MAX_REVOCATION_FEED_BYTES) {
    throw new Error("Signed revocations.json exceeds 64 KiB limit");
  }

  fs.rmSync(DIST_DIR, { recursive: true, force: true });
  const v1Dir = path.join(DIST_DIR, "v1");
  const pkgOutDir = path.join(v1Dir, "packages");
  fs.mkdirSync(pkgOutDir, { recursive: true });

  fs.writeFileSync(path.join(v1Dir, "index.json"), indexJson + "\n");
  fs.writeFileSync(path.join(v1Dir, "revocations.json"), revJson + "\n");
  fs.writeFileSync(path.join(v1Dir, "root.pub"), pubHex + "\n");
  for (const ext of catalogSrc.extensions) {
    fs.copyFileSync(path.join(PACKAGES_DIR, ext.package), path.join(pkgOutDir, ext.package));
  }

  const html = renderHtml({
    catalogEpoch: catalogSrc.epoch,
    revocationsEpoch: revSrc.epoch,
    rootPubHex: pubHex,
    baseUrl,
    uiEntries,
  });
  fs.writeFileSync(path.join(DIST_DIR, "index.html"), html);
  fs.writeFileSync(path.join(DIST_DIR, ".nojekyll"), "");

  console.log(
    `Built Sillage Store into dist/: ${entries.length} extensions, ` +
      `index.json (${Buffer.byteLength(indexJson)} B), revocations.json (${Buffer.byteLength(revJson)} B), ` +
      `root=${pubHex}`
  );
}

main();
