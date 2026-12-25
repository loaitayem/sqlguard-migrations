# SQLGuard playground

Browser demo for [SQLGuard](https://github.com/loaitayem/sqlguard-migrations), the VS Code extension that audits Postgres and SQLite migration SQL for lock risk, missing `CONCURRENTLY` and `NOT VALID`, unbounded writes and hardcoded secrets. Intended GitHub Pages address: `https://loaitayem.github.io/sqlguard-migrations/` (not deployed yet).

Paste a file, pick a sample, or open a local file: the audit runs in the tab. The page's Content-Security-Policy (`connect-src 'none'`) means it cannot make any network request, so there is nothing to upload and no analytics, fonts or CDNs. The "Try to send data out" button shows the browser refusing a request. A dropped or opened file is read with the browser's file reader and kept in memory only.

## What it does

- Four samples: Outage-Risk Postgres Migration (missing `CONCURRENTLY`, missing `NOT VALID`, missing `lock_timeout`, `ALTER COLUMN TYPE`, a hardcoded password), Transaction-Block Trap (`CREATE INDEX CONCURRENTLY` inside `BEGIN`/`COMMIT`, plus a `DELETE` with no `WHERE`), Hardened Safe Postgres Migration (0 findings) and SQLite Migration (clean on SQLite; the same text flags lock rules when the dialect is postgres).
- Dashboard: safety score 0-100, highest Postgres lock level, and a findings table filtered by severity or text. Password and token literals are not copied into findings or into SARIF, CSV or Markdown.
- Safe auto-fix preview: a unified diff that inserts `SET lock_timeout`, adds `CONCURRENTLY` outside a transaction, and adds `NOT VALID` on a new check or foreign key. It is a preview; nothing is edited.
- Downloads: SARIF 2.1.0, formula-safe CSV and escaped Markdown.

The audit rules are the extension's own code. `js/sqlguard-engine.js` is generated from the extension core by `scripts/bundle-engine.mjs` (comments removed; the Node `crypto` SARIF fingerprint is replaced by the pure-JS `js/sha256.js`). `js/site-tools.js` adds the page logic and `js/presets.js` the samples.

## Free vs Pro

The extension's free tier audits with 16 rules (SG-000 to SG-015). Pro ($19, one-time) adds the safety score, the lock-level summary, the safe-rewrite diff preview and the exports. This page shows those on text you give it and has no checkout link: it will be added to the extension README when the listing is ready. It makes no claims about users, installs or reviews. Built with AI assistance and checked with automated tests.

## Run and test

No install step and no dependencies. Serve the folder with any static server (module scripts do not load from `file://`):

```sh
python3 -m http.server 8080
node --test test/*.test.mjs
node scripts/verify-chrome.mjs
node scripts/hygiene.mjs
node scripts/bundle-engine.mjs --check
```

To publish on GitHub Pages, copy `index.html`, `css/` and `js/` to the root of the `gh-pages` branch of `sqlguard-migrations`. Every asset path is relative (`./`), so it works at `/` and at `/sqlguard-migrations/`.

## License

Free to use, not to resell. See [LICENSE](LICENSE).
