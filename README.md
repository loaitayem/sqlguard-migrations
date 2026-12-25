# SQLGuard — Postgres & SQLite Migration Safety & Lock Auditor

> **Interactive Browser Playground (zero egress):** https://loaitayem.github.io/sqlguard-migrations/
> **Free launch edition (v1.0.0):** Every free-tier SQL migration check (SG-000 through SG-015) runs 100% offline. Pro license checkout is opening soon — see this repository for release updates.


Lint your SQL migrations **offline, inside VS Code**, before they take your database down. No database connection, no account, no telemetry. Free mode never touches the network.

The usual outage is not a bad query: it is a harmless-looking `ALTER TABLE` that waits for a lock and queues every other query behind it. SQLGuard flags the statements that cause this while you type.

## Free (always, offline)

- **16 audit rules** (`SG-000` to `SG-015`) as squiggles, in the Problems panel and on hover. Each Postgres locking finding names the lock it takes.
- **Quote- and comment-aware.** A real tokenizer reads `--` comments, nested `/* */` comments, `'strings'` (with `''` and `E'\''` escapes), `"quoted identifiers"` and Postgres dollar-quoted bodies (`$$...$$`, `$tag$...$tag$`) first. A keyword inside any of those never triggers a rule, and statements split on `;` only outside them. CRLF files and a UTF-8 BOM are handled.
- **Ignore comments**: `-- sqlguard-ignore SG-001` on the same line or the line above (it covers the whole statement), `-- sqlguard-ignore` for every rule on that statement, `-- sqlguard-ignore-file SG-011` (or bare) for the whole file. `SG-008` (destructive statements) only accepts an explicit `-- sqlguard-ignore SG-008`; a bare ignore does not acknowledge a `DROP`.
- Tables created earlier in the same migration are exempt from the lock rules, because nobody can be waiting on a table that does not exist yet.

## Pro ($19 lifetime, one-time via Polar.sh)

- **Audit all workspace SQL files** with a **0-100 Migration Safety Score** and the **highest Postgres lock level** each migration requests (`NONE`, `SHARE UPDATE EXCLUSIVE`, `SHARE`, `SHARE ROW EXCLUSIVE`, `ACCESS EXCLUSIVE`).
- **Safe rewrite diff preview**: exact unified diffs that turn `CREATE INDEX` into `CREATE INDEX CONCURRENTLY` (never inside `BEGIN ... COMMIT`, never `ON ONLY`), add `NOT VALID` to `ADD CONSTRAINT ... FOREIGN KEY / CHECK` with a follow-up `VALIDATE CONSTRAINT` comment, and insert `SET lock_timeout = '5s';` before the first statement. Comments and string literals are never edited, and applying the result again changes nothing. Dry run only: your files are never edited. Verified with the real `patch` tool on LF, CRLF, BOM and no-final-newline files.
- **Export** to **SARIF 2.1.0**, **Markdown** (all untrusted text escaped) and formula-safe **CSV**.

Free users never contact any server. Pro sends only the license key and organization id to Polar.sh and caches the result locally for a 30-day offline grace period. The cache is tamper-evident against accidental corruption only; it is not a cryptographic proof against the local user.

## Commands

| Command | Tier |
| --- | --- |
| `SQLGuard: Audit Active SQL Migration` | Free |
| `SQLGuard: Audit All Workspace SQL Files (Pro)` | Pro |
| `SQLGuard: Export SARIF / CSV / Markdown Report (Pro)` | Pro |
| `SQLGuard: Preview Safe Rewrite Diff (Pro)` | Pro |
| `SQLGuard: Activate / Manage Pro License` | Free |

## Rules

| Id | Severity | Dialect | What it catches |
| --- | --- | --- | --- |
| SG-000 | error | both | Unterminated string, comment, quoted identifier or dollar quote; unbalanced parentheses |
| SG-001 | warning | postgres | `CREATE INDEX` without `CONCURRENTLY` (SHARE lock, blocks writes) and `DROP INDEX` without it (ACCESS EXCLUSIVE) |
| SG-002 | error | postgres | `CREATE/DROP INDEX CONCURRENTLY` inside `BEGIN ... COMMIT` (a runtime error) |
| SG-003 | warning | postgres | `ADD CONSTRAINT ... FOREIGN KEY / CHECK` without `NOT VALID` (full-table scan under the lock) |
| SG-004 | warning | postgres | `ALTER COLUMN ... TYPE` (usually a table rewrite under ACCESS EXCLUSIVE) |
| SG-005 | error | both | `ADD COLUMN ... NOT NULL` without a `DEFAULT` (fails on any non-empty table) |
| SG-006 | warning | postgres | `ADD COLUMN` with a volatile default (`random()`, `gen_random_uuid()`, `clock_timestamp()`, `nextval()`, `serial` types): table rewrite even on Postgres 11+ |
| SG-007 | warning | postgres | `SET NOT NULL` without an earlier `CHECK (col IS NOT NULL)` guard |
| SG-008 | warning | both | `DROP TABLE`, `DROP COLUMN`, `TRUNCATE` without an explicit `-- sqlguard-ignore SG-008` |
| SG-009 | error | both | `UPDATE` / `DELETE` without `WHERE` (or with `WHERE true` / `WHERE 1 = 1`) |
| SG-010 | warning | postgres | DDL or `TRUNCATE` with no `lock_timeout` in effect (`SET LOCAL` counts only inside its transaction; `= 0`, `RESET` and a rollback undo it) |
| SG-011 | info | postgres | The first statement that alters, drops, truncates, updates or deletes runs with no `statement_timeout` in effect (a `SET` placed after it, or a `SET LOCAL` outside a transaction, does not count) |
| SG-012 | warning | both | `CREATE TABLE` foreign key column with no matching index (or leading primary key / unique column) in the migration |
| SG-013 | info | postgres | `varchar(n)`, `char(n)`, `timestamp` without time zone |
| SG-014 | warning | both | `SELECT *` inside `CREATE VIEW` / `CREATE MATERIALIZED VIEW` |
| SG-015 | error | both | Hardcoded `PASSWORD '...'` or key-shaped literal (`sk_live_`, `ghp_`, `AKIA...`, private keys). The value is never repeated in a message, report or hover |

## Settings

| Setting | Default | Description |
| --- | --- | --- |
| `sqlguard.enable` | `true` | Show diagnostics |
| `sqlguard.dialect` | `postgres` | `sqlite` skips the Postgres-only locking and type rules |
| `sqlguard.ignoreRules` | `[]` | Rule ids to silence everywhere |

## Notes and limits

- SQLGuard is a static linter. It does not connect to a database, know table sizes or row counts, or see SQL generated by an ORM at run time. A flagged statement on a tiny table may be fine; an unflagged one is not a guarantee.
- It cannot see whether your migration tool wraps each file in a transaction. If it does, `CONCURRENTLY` must live in its own non-transactional migration.
- Lock levels are the strongest lock the statement can request, from the Postgres documentation; the hold time depends on your data.
- Placeholders such as `PASSWORD '${DB_PASSWORD}'` or psql's `PASSWORD :'pw'` are not treated as hardcoded secrets.

Free to use, not to resell: see `LICENSE`.

## Scan a whole repository

This check is one of the six engines in GuardSuite: EnvGuard, SpecGuard, ActionGuard, DockerGuard, SQLGuard and KubeGuard, run together offline over a repository with CI gates and HTML, SARIF, CSV and JSON reports. Try the free in-browser playground at https://loaitayem.github.io/guardsuite-cli/ or get the Pro command line tool ($29, one-time) at https://loaitayem.itch.io/guardsuite-cli.

© 2026 FABROQ LLC. Terms of use: see [LICENSE](LICENSE).
