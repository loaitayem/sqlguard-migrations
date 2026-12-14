import test from 'node:test';
import assert from 'node:assert/strict';
import { require } from './helpers.mjs';

const { audit, RULES } = require('../src/core/auditor.js');
const P = require('../src/core/sql-parser.js');
const S = (...l) => l.join('\n') + '\n';
const ids = (sql, o) => audit(sql, o).findings.map((f) => f.ruleId);
const has = (sql, id, o) => ids(sql, o).includes(id);
const find = (sql, id, o) => audit(sql, o).findings.find((f) => f.ruleId === id);
const TIMEOUTS = ["SET lock_timeout = '5s';", "SET statement_timeout = '60s';"];

test('rules: exactly 16 rules SG-000..SG-015 with severity, category, dialects and help', () => {
  assert.deepEqual(RULES.map((r) => r.id), Array.from({ length: 16 }, (_, i) => `SG-${String(i).padStart(3, '0')}`));
  for (const r of RULES) assert.ok(['error', 'warning', 'info'].includes(r.severity) && r.category && r.dialects.length && r.help.length > 40, r.id);
});

test('SG-000: unterminated string, comment, dollar quote and quoted identifier are errors with a position', () => {
  for (const sql of ["SELECT 'abc;\n", 'SELECT 1; /* x', 'SELECT $a$ x;', 'SELECT "x;']) {
    const f = find(sql, 'SG-000');
    assert.ok(f && f.severity === 'error', sql);
    assert.ok(f.line >= 1);
  }
  assert.equal(has(S('SELECT 1;', 'SELECT 2;'), 'SG-000'), false);
});

test('SG-000: an extra or a missing parenthesis is flagged, a balanced statement is not', () => {
  assert.ok(has(S('SELECT (1));'), 'SG-000'));
  const open = find(S('CREATE TABLE t (id int;'), 'SG-000');
  assert.match(open.message, /Unclosed parenthesis/);
  assert.equal(has(S('CREATE TABLE t (id int, n numeric(10, 2));'), 'SG-000'), false);
});

test('SG-001: CREATE INDEX on an existing table is flagged with a SHARE lock; CONCURRENTLY and new tables are not', () => {
  const f = find(S('CREATE INDEX i ON users (email);'), 'SG-001');
  assert.deepEqual([f.severity, f.lock, f.fixable, f.line], ['warning', 'SHARE', true, 1]);
  assert.ok(has(S('CREATE UNIQUE INDEX i ON users (email);'), 'SG-001'));
  assert.equal(has(S('CREATE INDEX CONCURRENTLY i ON users (email);'), 'SG-001'), false);
  assert.equal(has(S('CREATE TABLE t (a int);', 'CREATE INDEX i ON t (a);'), 'SG-001'), false);
  assert.equal(has(S('CREATE TABLE s.t (a int);', 'CREATE INDEX i ON s.t (a);'), 'SG-001'), false);
});

test('SG-001: DROP INDEX is flagged (ACCESS EXCLUSIVE) unless CONCURRENTLY; inside a transaction the fix is withheld', () => {
  const d = find(S('DROP INDEX idx;'), 'SG-001');
  assert.deepEqual([d.lock, d.fixable], ['ACCESS EXCLUSIVE', false]);
  assert.equal(has(S('DROP INDEX CONCURRENTLY idx;'), 'SG-001'), false);
  const tx = find(S('BEGIN;', 'CREATE INDEX i ON users (a);', 'COMMIT;'), 'SG-001');
  assert.equal(tx.fixable, false);
  assert.equal(find(S('CREATE INDEX i ON ONLY parent (a);'), 'SG-001').fixable, false);
});

test('SG-002: CREATE INDEX CONCURRENTLY inside BEGIN..COMMIT is an error; before BEGIN and after COMMIT it is fine', () => {
  const sql = S('CREATE INDEX CONCURRENTLY a ON t (x);', 'BEGIN;', 'CREATE INDEX CONCURRENTLY b ON t (y);', 'COMMIT;', 'CREATE INDEX CONCURRENTLY c ON t (z);');
  const f = audit(sql).findings.filter((x) => x.ruleId === 'SG-002');
  assert.deepEqual(f.map((x) => [x.line, x.severity]), [[3, 'error']]);
});

test('SG-002: START TRANSACTION and DROP INDEX CONCURRENTLY count; ROLLBACK TO and COMMIT PREPARED do not end the block; ROLLBACK does', () => {
  assert.ok(has(S('START TRANSACTION;', 'DROP INDEX CONCURRENTLY i;', 'COMMIT;'), 'SG-002'));
  assert.ok(has(S('BEGIN;', 'SAVEPOINT s;', 'ROLLBACK TO SAVEPOINT s;', 'CREATE INDEX CONCURRENTLY i ON t (a);'), 'SG-002'));
  assert.ok(has(S('BEGIN;', 'COMMIT PREPARED \'x\';', 'CREATE INDEX CONCURRENTLY i ON t (a);'), 'SG-002'));
  assert.equal(has(S('BEGIN;', 'ROLLBACK;', 'CREATE INDEX CONCURRENTLY i ON t (a);'), 'SG-002'), false);
  assert.equal(has(S('BEGIN;', 'END;', 'CREATE INDEX CONCURRENTLY i ON t (a);'), 'SG-002'), false);
});

test('SG-003: ADD FOREIGN KEY / CHECK without NOT VALID is flagged; NOT VALID, other constraints and new tables are not', () => {
  assert.ok(has(S('ALTER TABLE o ADD CONSTRAINT fk FOREIGN KEY (u) REFERENCES users (id);'), 'SG-003'));
  assert.ok(has(S('ALTER TABLE o ADD CONSTRAINT c CHECK (n > 0);'), 'SG-003'));
  assert.ok(has(S('ALTER TABLE o ADD FOREIGN KEY (u) REFERENCES users (id);'), 'SG-003'));
  assert.equal(has(S('ALTER TABLE o ADD CONSTRAINT fk FOREIGN KEY (u) REFERENCES users (id) NOT VALID;'), 'SG-003'), false);
  assert.equal(has(S('ALTER TABLE o ADD CONSTRAINT p PRIMARY KEY USING INDEX i;'), 'SG-003'), false);
  assert.equal(has(S('CREATE TABLE o (u int);', 'ALTER TABLE o ADD CONSTRAINT c CHECK (u > 0);'), 'SG-003'), false);
  assert.equal(find(S('ALTER TABLE o ADD CONSTRAINT fk FOREIGN KEY (u) REFERENCES users (id);'), 'SG-003').lock, 'SHARE ROW EXCLUSIVE');
});

test('SG-003: each ADD in a multi-action ALTER is judged on its own', () => {
  const sql = S('ALTER TABLE o ADD CONSTRAINT a CHECK (x > 0) NOT VALID, ADD CONSTRAINT b CHECK (y > 0);');
  const f = audit(sql).findings.filter((x) => x.ruleId === 'SG-003');
  assert.equal(f.length, 1);
  assert.match(f[0].message, /constraint b/);
});

test('SG-004: ALTER COLUMN TYPE in all spellings is flagged; SET DEFAULT and new tables are not', () => {
  for (const a of ['ALTER COLUMN a TYPE bigint', 'ALTER a TYPE bigint', 'ALTER COLUMN a SET DATA TYPE bigint', 'ALTER COLUMN a TYPE text USING a::text']) assert.ok(has(S(`ALTER TABLE t ${a};`), 'SG-004'), a);
  assert.equal(has(S('ALTER TABLE t ALTER COLUMN a SET DEFAULT 1;'), 'SG-004'), false);
  assert.equal(has(S('CREATE TABLE t (a int);', 'ALTER TABLE t ALTER COLUMN a TYPE bigint;'), 'SG-004'), false);
});

test('SG-005: ADD COLUMN NOT NULL without a DEFAULT is an error on both dialects; DEFAULT, nullable, serial and identity are fine', () => {
  const bad = S('ALTER TABLE t ADD COLUMN c int NOT NULL;');
  assert.equal(find(bad, 'SG-005').severity, 'error');
  assert.ok(has(bad, 'SG-005', { dialect: 'sqlite' }));
  assert.ok(has(S('ALTER TABLE t ADD c int NOT NULL;'), 'SG-005'));
  for (const ok of ['ADD COLUMN c int NOT NULL DEFAULT 0', 'ADD COLUMN c int', 'ADD COLUMN c int DEFAULT 0 NOT NULL', 'ADD COLUMN c bigint GENERATED ALWAYS AS IDENTITY NOT NULL']) assert.equal(has(S(`ALTER TABLE t ${ok};`), 'SG-005'), false, ok);
});

test('SG-006: volatile defaults and serial types are flagged; constant and stable defaults are not', () => {
  for (const d of ['gen_random_uuid()', 'random()', 'clock_timestamp()', "nextval('s')", 'pg_catalog.random()', 'uuid_generate_v4()', '(random() * 10)::int']) {
    assert.ok(has(S(`ALTER TABLE t ADD COLUMN c numeric DEFAULT ${d};`), 'SG-006'), d);
  }
  assert.ok(has(S('ALTER TABLE t ADD COLUMN c bigserial;'), 'SG-006'));
  for (const d of ['now()', '0', "'random()'", 'current_timestamp', 'NULL']) assert.equal(has(S(`ALTER TABLE t ADD COLUMN c text DEFAULT ${d};`), 'SG-006'), false, d);
  assert.equal(has(S("ALTER TABLE t ADD COLUMN c int DEFAULT 1 CHECK (random() < 2);"), 'SG-006'), false);
});

test('SG-007: SET NOT NULL is flagged unless an earlier CHECK (col IS NOT NULL) guard on the same table and column exists', () => {
  assert.ok(has(S('ALTER TABLE t ALTER COLUMN a SET NOT NULL;'), 'SG-007'));
  const guarded = S('ALTER TABLE t ADD CONSTRAINT g CHECK (a IS NOT NULL) NOT VALID;', 'ALTER TABLE t VALIDATE CONSTRAINT g;', 'ALTER TABLE t ALTER COLUMN a SET NOT NULL;');
  assert.equal(has(guarded, 'SG-007'), false);
  assert.ok(has(guarded.replace('SET NOT NULL', 'SET NOT NULL').replace('ALTER COLUMN a SET', 'ALTER COLUMN b SET'), 'SG-007'));
  assert.ok(has(guarded.replace('ALTER TABLE t ALTER', 'ALTER TABLE u ALTER'), 'SG-007'));
  assert.ok(has(S('ALTER TABLE t ALTER COLUMN a SET NOT NULL;', 'ALTER TABLE t ADD CONSTRAINT g CHECK (a IS NOT NULL) NOT VALID;'), 'SG-007'));
});

test('SG-008: DROP TABLE, DROP COLUMN and TRUNCATE need an explicit ack; the explicit id on the line above or the same line silences them', () => {
  for (const sql of ['DROP TABLE old;', 'DROP TABLE IF EXISTS old;', 'ALTER TABLE t DROP COLUMN c;', 'ALTER TABLE t DROP c;', 'TRUNCATE TABLE t;', 'TRUNCATE t;']) assert.ok(has(S(sql), 'SG-008'), sql);
  assert.equal(has(S('-- sqlguard-ignore SG-008', 'DROP TABLE old;'), 'SG-008'), false);
  assert.equal(has(S('DROP TABLE old; -- sqlguard-ignore SG-008'), 'SG-008'), false);
  assert.equal(has(S('ALTER TABLE t DROP CONSTRAINT c;'), 'SG-008'), false);
  assert.equal(has(S('CREATE TABLE tmp (a int);', 'DROP TABLE tmp;'), 'SG-008'), false);
});

test('SG-008: a bare sqlguard-ignore or sqlguard-ignore-file does not acknowledge a destructive statement, the setting and explicit ids do', () => {
  assert.ok(has(S('-- sqlguard-ignore', 'DROP TABLE old;'), 'SG-008'));
  assert.ok(has(S('-- sqlguard-ignore-file', 'DROP TABLE old;'), 'SG-008'));
  assert.equal(has(S('-- sqlguard-ignore-file SG-008', 'DROP TABLE old;'), 'SG-008'), false);
  assert.equal(has(S('DROP TABLE old;'), 'SG-008', { ignoreRules: ['sg-008'] }), false);
});

test('SG-009: UPDATE and DELETE without WHERE are errors; WHERE true and WHERE 1 = 1 count as unbounded', () => {
  for (const sql of ['UPDATE t SET a = 1;', 'DELETE FROM t;', 'UPDATE t SET a = 1 WHERE true;', 'DELETE FROM t WHERE 1 = 1;', 'DELETE FROM t USING u;', "UPDATE t SET a = (SELECT b FROM u WHERE u.id = 1);"]) {
    assert.equal(find(S(sql), 'SG-009')?.severity, 'error', sql);
  }
  for (const sql of ['UPDATE t SET a = 1 WHERE id = 5;', 'DELETE FROM t WHERE id IN (SELECT id FROM u);', 'DELETE FROM t WHERE 1 = 2;', 'UPDATE t SET a = 1 WHERE CURRENT OF c;']) assert.equal(has(S(sql), 'SG-009'), false, sql);
});

test('SG-009: CTE writes are judged, ON CONFLICT DO UPDATE and keywords inside strings are not', () => {
  assert.ok(has(S('WITH x AS (SELECT 1) DELETE FROM t;'), 'SG-009'));
  assert.equal(has(S('WITH x AS (SELECT 1) DELETE FROM t WHERE id = 1;'), 'SG-009'), false);
  assert.equal(has(S('INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET a = 2;'), 'SG-009'), false);
  assert.equal(has(S("INSERT INTO log VALUES ('DELETE FROM t');"), 'SG-009'), false);
});

test('SG-010: DDL without lock_timeout is flagged once at the first DDL; a prior SET lock_timeout (any spelling) silences it', () => {
  const f = audit(S('SELECT 1;', 'ALTER TABLE a ADD COLUMN c int;', 'ALTER TABLE b ADD COLUMN c int;')).findings.filter((x) => x.ruleId === 'SG-010');
  assert.deepEqual(f.map((x) => x.line), [2]);
  for (const set of ["SET lock_timeout = '5s';", "SET lock_timeout TO 2000;", "SET SESSION lock_timeout = '1s';", "SELECT set_config('lock_timeout', '5s', false);"]) {
    assert.equal(has(S(set, 'ALTER TABLE a ADD COLUMN c int;'), 'SG-010'), false, set);
  }
  assert.ok(has(S('ALTER TABLE a ADD COLUMN c int;', "SET lock_timeout = '5s';"), 'SG-010'));
  assert.equal(has(S('CREATE TABLE t (a int);', 'CREATE INDEX i ON t (a);'), 'SG-010'), false);
});

test('SG-010: SET LOCAL counts only inside a transaction; = 0, DEFAULT and RESET switch the guard off again', () => {
  assert.ok(has(S("SET LOCAL lock_timeout = '5s';", 'ALTER TABLE a ADD COLUMN c int;'), 'SG-010'));
  assert.equal(has(S('BEGIN;', "SET LOCAL lock_timeout = '5s';", 'ALTER TABLE a ADD COLUMN c int;', 'COMMIT;'), 'SG-010'), false);
  assert.ok(has(S('BEGIN;', "SET LOCAL lock_timeout = '5s';", 'COMMIT;', 'ALTER TABLE a ADD COLUMN c int;'), 'SG-010'));
  assert.ok(has(S('BEGIN;', "SET LOCAL lock_timeout = '5s';", 'COMMIT;', 'BEGIN;', 'ALTER TABLE a ADD COLUMN c int;', 'COMMIT;'), 'SG-010'), 'SET LOCAL ends with the transaction');
  assert.ok(has(S("SET lock_timeout = '5s';", 'SET lock_timeout = 0;', 'ALTER TABLE a ADD COLUMN c int;'), 'SG-010'));
  assert.ok(has(S("SET lock_timeout = '5s';", 'SET lock_timeout TO DEFAULT;', 'ALTER TABLE a ADD COLUMN c int;'), 'SG-010'));
  assert.ok(has(S("SET lock_timeout = '5s';", 'RESET lock_timeout;', 'ALTER TABLE a ADD COLUMN c int;'), 'SG-010'));
  assert.equal(has(S("SET lock_timeout = '5s';", "SET statement_timeout = 0;", 'ALTER TABLE a ADD COLUMN c int;'), 'SG-010'), false);
});

test('SG-011: a migration that alters, drops, updates or deletes without statement_timeout gets an info; a timeout in effect before the first heavy statement silences it', () => {
  const f = find(S("SET lock_timeout = '5s';", 'UPDATE t SET a = 1 WHERE id = 1;'), 'SG-011');
  assert.deepEqual([f.severity, f.line], ['info', 2]);
  assert.equal(has(S("SET statement_timeout = '60s';", 'UPDATE t SET a = 1 WHERE id = 1;'), 'SG-011'), false);
  assert.ok(has(S('UPDATE t SET a = 1 WHERE id = 1;', "SET statement_timeout TO '1min';"), 'SG-011'), 'a timeout set after the write cannot bound it');
  assert.equal(has(S('CREATE TABLE t (a int);'), 'SG-011'), false);
  assert.ok(has(S("SET statement_timeout = 0;", 'DELETE FROM t WHERE a = 1;'), 'SG-011'));
});

test('SG-012: a foreign key column in CREATE TABLE needs an index; CREATE INDEX (before or after), a leading PK/UNIQUE column or inline PRIMARY KEY covers it', () => {
  assert.ok(has(S('CREATE TABLE c (id int PRIMARY KEY, p int REFERENCES parent (id));'), 'SG-012'));
  assert.ok(has(S('CREATE TABLE c (id int, p int, FOREIGN KEY (p) REFERENCES parent (id));'), 'SG-012'));
  assert.equal(has(S('CREATE TABLE c (p int REFERENCES parent (id));', 'CREATE INDEX ON c (p);'), 'SG-012'), false);
  assert.equal(has(S('CREATE INDEX i ON c (p);', 'CREATE TABLE c (p int REFERENCES parent (id));'), 'SG-012'), false);
  assert.equal(has(S('CREATE TABLE c (p int PRIMARY KEY REFERENCES parent (id));'), 'SG-012'), false);
  assert.equal(has(S('CREATE TABLE c (p int, q int, PRIMARY KEY (p, q), FOREIGN KEY (p) REFERENCES parent (id));'), 'SG-012'), false);
  assert.ok(has(S('CREATE TABLE c (p int, q int, PRIMARY KEY (q, p), FOREIGN KEY (p) REFERENCES parent (id));'), 'SG-012'));
  assert.ok(has(S('CREATE TABLE c (p int REFERENCES parent (id));', 'CREATE INDEX i ON other (p);'), 'SG-012'));
  assert.ok(has(S('CREATE TABLE c (p int REFERENCES parent (id));', 'CREATE INDEX i ON c (q, p);'), 'SG-012'));
});

test('SG-012: multi-column foreign keys need a matching multi-column prefix; sqlite files are judged too', () => {
  const fk = 'CREATE TABLE c (a int, b int, FOREIGN KEY (a, b) REFERENCES parent (x, y));';
  assert.ok(has(S(fk), 'SG-012'));
  assert.equal(has(S(fk, 'CREATE INDEX i ON c (b, a);'), 'SG-012'), false);
  assert.ok(has(S(fk, 'CREATE INDEX i ON c (a);'), 'SG-012'));
  assert.ok(has(S(fk), 'SG-012', { dialect: 'sqlite' }));
});

test('SG-013: varchar(n), char(n), character varying(n) and timestamp without time zone are info; text, varchar, timestamptz are not', () => {
  for (const t of ['varchar(20)', 'char(2)', 'character varying(10)', 'character(3)', 'timestamp', 'timestamp(3)', 'timestamp without time zone', 'VARCHAR (5)']) assert.equal(find(S(`CREATE TABLE t (c ${t});`), 'SG-013')?.severity, 'info', t);
  for (const t of ['text', 'varchar', 'timestamptz', 'timestamp with time zone', 'timestamp(3) with time zone', 'int']) assert.equal(has(S(`CREATE TABLE t (c ${t});`), 'SG-013'), false, t);
  assert.equal(has(S('CREATE TABLE t (timestamp timestamptz, char text);'), 'SG-013'), false);
  assert.ok(has(S('ALTER TABLE t ADD COLUMN c varchar(5);'), 'SG-013'));
  assert.ok(has(S('ALTER TABLE t ALTER COLUMN c TYPE varchar(5);'), 'SG-013'));
  assert.equal(has(S('CREATE TABLE t (c varchar(5));'), 'SG-013', { dialect: 'sqlite' }), false);
});

test('SG-014: SELECT * and t.* inside views are flagged; count(*), multiplication and explicit columns are not; plain queries are not judged', () => {
  for (const sql of ['CREATE VIEW v AS SELECT * FROM t;', 'CREATE OR REPLACE VIEW v AS SELECT t.* FROM t;', 'CREATE MATERIALIZED VIEW v AS SELECT a, * FROM t;', 'CREATE VIEW v AS SELECT DISTINCT * FROM t;', 'CREATE VIEW v AS SELECT DISTINCT ON (a) * FROM t;', 'CREATE VIEW v AS SELECT x FROM (SELECT * FROM t) s;']) assert.ok(has(S(sql), 'SG-014'), sql);
  for (const sql of ['CREATE VIEW v AS SELECT count(*) FROM t;', 'CREATE VIEW v AS SELECT a * b AS c FROM t;', 'CREATE VIEW v AS SELECT a, b FROM t;', 'SELECT * FROM t;', 'CREATE TABLE t AS SELECT * FROM u;']) assert.equal(has(S(sql), 'SG-014'), false, sql);
});

test('SG-015: a literal password or key-shaped value is an error and the secret is never repeated in any finding field', () => {
  const secret = 'Zx9-' + 'hunter2-s3cr3t';
  const key = 'sk_' + 'live_' + 'abcdefghijklmnopqrstuvwx';
  const sql = S(`CREATE USER bob WITH LOGIN PASSWORD '${secret}';`, `INSERT INTO cfg (k, v) VALUES ('stripe', '${key}');`, `ALTER ROLE ann PASSWORD $$${secret}$$;`);
  const f = audit(sql).findings.filter((x) => x.ruleId === 'SG-015');
  assert.deepEqual(f.map((x) => x.line), [1, 2, 3]);
  assert.equal(f[0].severity, 'error');
  assert.ok(!JSON.stringify(audit(sql).findings).includes(secret));
  assert.ok(!JSON.stringify(audit(sql).findings).includes(key));
});

test('SG-015: placeholders, psql variables, PASSWORD NULL and secrets inside comments are not flagged', () => {
  for (const v of ["'${DB_PASSWORD}'", "'{{ pw }}'", "'<password>'", "'%s'", ':\'pw\'', 'NULL', "'$1'"]) assert.equal(has(S(`CREATE USER bob PASSWORD ${v};`), 'SG-015'), false, v);
  assert.equal(has(S("-- CREATE USER bob PASSWORD 'hunter2';", "/* PASSWORD 'x' */"), 'SG-015'), false);
  assert.equal(has(S("CREATE USER bob PASSWORD 'hunter2';"), 'SG-015', { dialect: 'sqlite' }), true);
});

test('ignore directives: same line, line above (whole statement), multiple ids, file-level, bare, setting and strings that only look like directives', () => {
  const bad = 'CREATE INDEX i ON users (a);';
  assert.equal(has(S(`${bad} -- sqlguard-ignore SG-001`), 'SG-001'), false);
  assert.equal(has(S('-- sqlguard-ignore SG-001', bad), 'SG-001'), false);
  assert.equal(has(S('-- sqlguard-ignore SG-003, SG-001', bad), 'SG-001'), false);
  assert.equal(has(S('/* sqlguard-ignore SG-001 */', bad), 'SG-001'), false);
  assert.equal(has(S('-- sqlguard-ignore', bad), 'SG-001'), false);
  assert.equal(has(S('-- sqlguard-ignore-file SG-001', 'SELECT 1;', bad), 'SG-001'), false);
  assert.equal(has(S('-- sqlguard-ignore-file', 'SELECT 1;', bad), 'SG-001'), false);
  assert.equal(has(S(bad), 'SG-001', { ignoreRules: ['SG-001'] }), false);
  assert.ok(has(S('-- sqlguard-ignore SG-002', bad), 'SG-001'));
  assert.ok(has(S('-- sqlguard-ignore SG-001', 'SELECT 1;', bad), 'SG-001'));
  assert.ok(has(S("SELECT '-- sqlguard-ignore SG-001';", bad), 'SG-001'));
  assert.ok(has(S('SELECT 1;', '-- sqlguard-ignore SG-001', '', bad), 'SG-001'));
});

test('ignore directive above a multi-line statement covers every finding inside it', () => {
  const sql = S('-- sqlguard-ignore SG-003 SG-005', 'ALTER TABLE t', '  ADD CONSTRAINT c CHECK (a > 0),', '  ADD COLUMN d int NOT NULL;');
  assert.deepEqual(ids(sql).filter((i) => i === 'SG-003' || i === 'SG-005'), []);
});

test('dialect sqlite: Postgres-only locking and type rules are skipped, data-safety rules stay', () => {
  const sql = S('CREATE INDEX i ON users (a);', 'ALTER TABLE t ADD COLUMN c int NOT NULL;', 'DELETE FROM t;', 'DROP TABLE x;', 'CREATE TABLE y (a varchar(3), b timestamp);');
  const pg = ids(sql);
  const lite = ids(sql, { dialect: 'sqlite' });
  for (const id of ['SG-001', 'SG-010', 'SG-011', 'SG-013']) assert.ok(pg.includes(id) && !lite.includes(id), id);
  for (const id of ['SG-005', 'SG-008', 'SG-009']) assert.ok(pg.includes(id) && lite.includes(id), id);
});

test('lock summary: the highest lock level and per-statement locks follow Postgres lock modes', () => {
  const lv = (sql) => audit(sql).highestLock;
  assert.equal(lv(S('SELECT 1;')), 'NONE');
  assert.equal(lv(S('CREATE INDEX CONCURRENTLY i ON t (a);')), 'SHARE UPDATE EXCLUSIVE');
  assert.equal(lv(S('ALTER TABLE t VALIDATE CONSTRAINT c;')), 'SHARE UPDATE EXCLUSIVE');
  assert.equal(lv(S('CREATE INDEX i ON t (a);')), 'SHARE');
  assert.equal(lv(S('ALTER TABLE t ADD CONSTRAINT f FOREIGN KEY (a) REFERENCES u (id) NOT VALID;')), 'SHARE ROW EXCLUSIVE');
  assert.equal(lv(S('ALTER TABLE t ADD COLUMN c int;')), 'ACCESS EXCLUSIVE');
  assert.equal(lv(S('CREATE INDEX i ON t (a);', 'ALTER TABLE t ALTER COLUMN a TYPE bigint;')), 'ACCESS EXCLUSIVE');
  assert.equal(lv(S('CREATE TABLE t (a int);', 'ALTER TABLE t ADD COLUMN c int;', 'CREATE INDEX i ON t (a);')), 'NONE');
  const entry = audit(S('DROP TABLE x;')).locks[0];
  assert.deepEqual([entry.level, entry.line], ['ACCESS EXCLUSIVE', 1]);
});

test('findings carry line, column and end position of the offending tokens, sorted by position', () => {
  const sql = S('SELECT 1;', '  DELETE FROM t;', "UPDATE u SET a = 'x';");
  const f = audit(sql).findings.filter((x) => x.ruleId === 'SG-009');
  assert.deepEqual(f.map((x) => [x.line, x.col, x.endLine, x.endCol]), [[2, 2, 2, 8], [3, 0, 3, 6]]);
  const all = audit(S('DROP TABLE a;', 'DELETE FROM b;')).findings;
  for (let i = 1; i < all.length; i++) assert.ok(all[i - 1].line <= all[i].line);
});
const types = (sql) => P.tokenize(sql).tokens.map((t) => t.type);
const stmts = (sql) => P.parseSql(sql).statements.map((s) => s.tokens.map((t) => t.text).join(' '));

test('tokenizer: line comments run to the end of the line and never swallow the next line', () => {
  const t = P.tokenize('-- a ; b\nSELECT 1;').tokens;
  assert.deepEqual([t[0].type, t[0].kind, t[0].body, t[1].text], ['comment', 'line', ' a ; b', 'SELECT']);
});

test('tokenizer: block comments nest like Postgres and may span lines', () => {
  const r = P.tokenize('/* a /* b */ still comment ; */ SELECT 1;\n');
  assert.equal(r.errors.length, 0);
  assert.equal(r.tokens[0].type, 'comment');
  assert.equal(r.tokens[0].text, '/* a /* b */ still comment ; */');
  const multi = P.tokenize('/* one\ntwo */ SELECT 1').tokens[0];
  assert.deepEqual([multi.line, multi.endLine], [1, 2]);
});

test("tokenizer: '' inside a string is an escaped quote and ; inside a string never splits", () => {
  const r = P.tokenize("SELECT 'it''s; fine';");
  const s = r.tokens.find((t) => t.type === 'string');
  assert.equal(s.value, "it's; fine");
  assert.deepEqual(stmts("SELECT 'a;b'; SELECT 2;"), ["SELECT 'a;b'", 'SELECT 2']);
});

test("tokenizer: backslash escapes the quote only in E'...' strings", () => {
  assert.equal(P.tokenize("SELECT E'a\\'b;c';").tokens.find((t) => t.type === 'string').text, "E'a\\'b;c'");
  const plain = P.tokenize("SELECT 'a\\' ; SELECT 2;");
  assert.equal(plain.tokens.find((t) => t.type === 'string').text, "'a\\'");
  assert.equal(plain.errors.length, 0);
});

test('tokenizer: quoted identifiers use "" escapes, keep their text and are never keywords', () => {
  const t = P.tokenize('ALTER TABLE "drop ""me"";" ADD COLUMN `x` int;').tokens;
  const q = t.find((x) => x.type === 'qident');
  assert.equal(q.value, 'drop "me";');
  assert.equal(t.filter((x) => x.type === 'qident').length, 2);
  assert.equal(stmts('SELECT "a;b";').length, 1);
});

test('tokenizer: dollar quotes, tagged or not, hide everything inside, including other dollar tags and semicolons', () => {
  const sql = 'CREATE FUNCTION f() RETURNS void AS $fn$ BEGIN DELETE FROM x; $$ DROP TABLE y; $$; END $fn$ LANGUAGE plpgsql; SELECT $$a;b$$;';
  const r = P.parseSql(sql);
  assert.equal(r.errors.length, 0);
  assert.equal(r.statements.length, 2);
  const d = r.tokens.filter((t) => t.type === 'dollar');
  assert.deepEqual(d.map((t) => t.tag), ['$fn$', '$$']);
  assert.ok(d[0].value.includes('$$ DROP TABLE y; $$'));
});

test('tokenizer: $1 is a parameter, and a $ inside an identifier is not a dollar quote', () => {
  assert.deepEqual(types('SELECT $1, a$b$c;').filter((x) => x !== 'punct'), ['word', 'param', 'word']);
  assert.equal(P.tokenize('SELECT a$b$ FROM t;').errors.length, 0);
});

test('tokenizer: unterminated string, block comment, quoted identifier and dollar quote are reported with their start line', () => {
  for (const [sql, re] of [["SELECT 'abc\nFROM t;", /string/i], ['SELECT 1; /* open\nSELECT 2;', /block comment/i], ['SELECT "abc;', /identifier/i], ['SELECT $x$ abc ;', /dollar/i]]) {
    const r = P.tokenize(sql);
    assert.equal(r.errors.length, 1, sql);
    assert.match(r.errors[0].message, re);
  }
  assert.equal(P.tokenize("SELECT 1;\nSELECT 'abc").errors[0].line, 2);
});

test('tokenizer: CRLF files keep line numbers, columns are per line and a UTF-8 BOM is not counted', () => {
  const r = P.tokenize('﻿SELECT 1;\r\nDROP TABLE t;\r\n');
  assert.equal(r.bom, true);
  const sel = r.tokens[0];
  assert.deepEqual([sel.line, sel.col], [1, 0]);
  const drop = r.tokens.find((t) => t.upper === 'DROP');
  assert.deepEqual([drop.line, drop.col], [2, 0]);
  assert.equal(P.splitStatements(r.tokens).length, 2);
  assert.equal(P.tokenize('x\n\ny').tokens[1].line, 3);
});

test('statements: split only on top-level semicolons, record spans and whether they were terminated', () => {
  const r = P.parseSql('SELECT 1;\nSELECT 2');
  assert.deepEqual(r.statements.map((s) => [s.line, s.endLine, s.semi]), [[1, 1, true], [2, 2, false]]);
  assert.equal(P.parseSql(';;;').statements.length, 0);
});

test('statements: BEGIN ATOMIC bodies and trigger bodies stay one statement; CASE ... END inside does not end them', () => {
  const fn = 'CREATE FUNCTION f(a int) RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT CASE WHEN a > 1 THEN 1 ELSE 2 END; SELECT 3; END; SELECT 9;';
  assert.deepEqual(P.parseSql(fn).statements.map((s) => s.tokens[0].text), ['CREATE', 'SELECT']);
  const trg = 'CREATE TRIGGER t AFTER INSERT ON a BEGIN UPDATE b SET c = 1; DELETE FROM d; END; SELECT 1;';
  assert.equal(P.parseSql(trg).statements.length, 2);
  assert.equal(P.parseSql('BEGIN; SELECT 1; COMMIT;').statements.length, 3);
});

test('statements: a CREATE RULE with several commands in parentheses is one statement', () => {
  const sql = 'CREATE RULE r AS ON INSERT TO t DO ALSO (INSERT INTO a VALUES (1); INSERT INTO b VALUES (2)); SELECT 1;';
  assert.equal(P.parseSql(sql).statements.length, 2);
  assert.ok(!audit(sql).findings.some((f) => f.ruleId === 'SG-000'));
});

test('directives: only real comments count, never text inside a string, identifier or dollar body', () => {
  const real = P.parseSql('SELECT 1; -- sqlguard-ignore SG-001, SG-002\n/* sqlguard-ignore-file SG-011 */');
  assert.deepEqual([...real.directives.lines[0].rules], ['SG-001', 'SG-002']);
  assert.deepEqual([...real.directives.file.rules], ['SG-011']);
  const fake = P.parseSql("SELECT '-- sqlguard-ignore-file', \"-- sqlguard-ignore\", $$-- sqlguard-ignore$$;");
  assert.equal(fake.directives.lines.length, 0);
  assert.equal(fake.directives.file.all, false);
});

test('no false positives: every rule keyword hidden in a comment, string, quoted name or dollar body yields zero findings', () => {
  const sql = [
    "-- CREATE INDEX i ON t(a); DROP TABLE t; DELETE FROM t; TRUNCATE t; ALTER TABLE t ALTER COLUMN a TYPE int;",
    '/* ALTER TABLE t ADD COLUMN c int NOT NULL; UPDATE t SET a = 1; CREATE VIEW v AS SELECT * FROM t; */',
    "SELECT 'CREATE INDEX i ON t(a); DROP TABLE t; DELETE FROM t; CREATE USER u PASSWORD ''hunter2''' AS note;",
    'SELECT "DROP TABLE" FROM "CREATE INDEX";',
    "CREATE FUNCTION f() RETURNS void AS $$ BEGIN DELETE FROM x; DROP TABLE y; CREATE INDEX z ON x(a); END; $$ LANGUAGE plpgsql;",
    '',
  ].join('\n');
  assert.deepEqual(audit(sql).findings.map((f) => f.ruleId), []);
});

const FIXES = [
  ['SG-002', 'BEGIN; COMMIT AND CHAIN; CREATE INDEX CONCURRENTLY i ON t(a);', 1],
  ['SG-002', 'BEGIN; SAVEPOINT s; ROLLBACK TO SAVEPOINT s; DROP INDEX CONCURRENTLY i;', 1],
  ['SG-008', 'CREATE TABLE a(x int); DROP TABLE a, b;', 1],
  ['SG-008', 'CREATE TABLE a(x int); TRUNCATE a, b;', 1],
  ['SG-009', 'WITH d AS (DELETE FROM t RETURNING id) SELECT * FROM d;', 1],
  ['SG-009', 'DELETE FROM t WHERE (true) RETURNING id;', 1],
  ['SG-015', "ALTER ROLE r PASSWORD E'abc123';", 1],
  ['SG-004', 'ALTER TABLE t * ALTER COLUMN c TYPE text;', 1],
  ['SG-005', 'ALTER TABLE t ADD COLUMN c int NOT NULL DEFAULT NULL;', 1],
  ['SG-006', 'ALTER TABLE t ADD COLUMN c float DEFAULT "random"();', 1],
  ['SG-007', 'ALTER TABLE t ADD CHECK (a IS NOT NULL OR b); ALTER TABLE t ALTER COLUMN a SET NOT NULL;', 1],
  ['SG-012', 'CREATE TABLE c (p int REFERENCES q(id)); CREATE INDEX ON c(p) WHERE p > 5;', 1],
];
FIXES.forEach(([id, sql, n], i) => test(`audit repair ${i + 1}: ${id} on ${sql.slice(0, 44)}`, () => assert.equal(ids(sql).filter((x) => x === id).length, n)));
