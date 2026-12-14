import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { loadSource, swap, ORG_ID, KEY, createVsCode, makeDoc, loadExtension, tmpDir } from './helpers.mjs';

/**
 * Real source-mutation killers. Each case compiles the real source in memory, applies ONE logic-changing
 * text mutation, and proves the invariant (a) passes on the real code and (b) FAILS on the mutant with an
 * assertion error. loadSource throws when the mutation anchor is missing, so drifted source fails loudly.
 */
function killer(name, { load, invariant }) {
  test(`mutation killer: ${name}`, async () => {
    await invariant(load(false));
    const mutant = load(true);
    await assert.rejects(async () => invariant(mutant), (err) => err instanceof assert.AssertionError);
  });
}
const mut = (rel, from, to) => (mutate) => loadSource(rel, mutate ? swap(from, to) : (s) => s);
const AUD = 'src/core/auditor.js';
const PAR = 'src/core/sql-parser.js';
const PRO = 'src/core/pro-features.js';
const LIC = 'src/core/license.js';
const withOrg = (s) => s.replace("'POLAR_ORG_ID_PLACEHOLDER'", `'${ORG_ID}'`);
const licMut = (from, to) => (mutate) => loadSource(LIC, (s) => (mutate ? swap(from, to)(withOrg(s)) : withOrg(s)));
const extMut = (from, to) => (mutate) => (vs) => loadExtension(vs, { mutateExtension: mutate ? swap(from, to) : undefined });

const S = (...l) => l.join('\n') + '\n';
const ids = (m, text, opts) => m.audit(text, opts).findings.map((f) => f.ruleId);
const T0 = Date.UTC(2026, 11, 14, 12);
const GRANT = { id: 'l', organization_id: ORG_ID, status: 'granted', expires_at: null };

// ---------------------------------------------------------------- auditor

killer('SG-001 flags indexes on tables created in the same migration (new-table exemption removed)', {
  load: mut(AUD, 'const onNewTable = !!keys && !old.length;', 'const onNewTable = false;'),
  invariant: (a) => assert.ok(!ids(a, S('CREATE TABLE t (a int);', 'CREATE INDEX i ON t (a);')).includes('SG-001')),
});

killer('SG-002 never leaves the transaction (COMMIT no longer ends the block)', {
  load: mut(AUD, "st.stmt.l = null;\n      inTx = false;", "st.stmt.l = null;\n      inTx = true;"),
  invariant: (a) => assert.ok(!ids(a, S('BEGIN;', 'COMMIT;', 'CREATE INDEX CONCURRENTLY i ON t (a);')).includes('SG-002')),
});

killer('SG-002 stops flagging CONCURRENTLY inside a transaction', {
  load: mut(AUD, 'if (d.concurrently && inTx) {', 'if (d.concurrently && !inTx) {'),
  invariant: (a) => assert.ok(ids(a, S('BEGIN;', 'CREATE INDEX CONCURRENTLY i ON t (a);', 'COMMIT;')).includes('SG-002')),
});

killer('SG-003 misreads NOT VALID (a validated constraint is reported as safe)', {
  load: mut(AUD, "W(t) === 'NOT' && W(a[idx + 1]) === 'VALID'", "W(t) === 'NOT' && W(a[idx + 1]) === 'VALIX'"),
  invariant: (a) => assert.ok(!ids(a, S('ALTER TABLE o ADD CONSTRAINT f FOREIGN KEY (u) REFERENCES p (id) NOT VALID;')).includes('SG-003')),
});

killer('SG-003 only checks foreign keys (CHECK constraints no longer flagged)', {
  load: mut(AUD, 'if ((fk || chk) && !a.notValid', 'if (fk && !a.notValid'),
  invariant: (a) => assert.ok(ids(a, S('ALTER TABLE o ADD CONSTRAINT c CHECK (n > 0);')).includes('SG-003')),
});

killer('SG-005 ignores an existing DEFAULT (flags NOT NULL DEFAULT 0)', {
  load: mut(AUD, 'notNull && (defIdx < 0 || nullDefault) && !serial', 'notNull && !serial'),
  invariant: (a) => assert.ok(!ids(a, S('ALTER TABLE t ADD COLUMN c int NOT NULL DEFAULT 0;')).includes('SG-005')),
});

killer('SG-006 forgets gen_random_uuid() as a volatile default', {
  load: mut(AUD, "'random', 'gen_random_uuid', ", "'random', "),
  invariant: (a) => assert.ok(ids(a, S('ALTER TABLE t ADD COLUMN c uuid DEFAULT gen_random_uuid();')).includes('SG-006')),
});

killer('SG-006 reads past the DEFAULT into a later CHECK constraint', {
  load: mut(AUD, 'if (depth0(i) && x.type === \'word\' && COLUMN_STOP.has(x.upper)) break;', 'if (false) break;'),
  invariant: (a) => assert.ok(!ids(a, S('ALTER TABLE t ADD COLUMN c int DEFAULT 1 CHECK (random() < 2);')).includes('SG-006')),
});

killer('SG-007 ignores the CHECK (col IS NOT NULL) guard', {
  load: mut(AUD, '!checks.some((c) => c.valid && c.cols.has(a.name))', 'true'),
  invariant: (a) => assert.ok(!ids(a, S('ALTER TABLE t ADD CONSTRAINT g CHECK (a IS NOT NULL) NOT VALID;', 'ALTER TABLE t VALIDATE CONSTRAINT g;', 'ALTER TABLE t ALTER COLUMN a SET NOT NULL;')).includes('SG-007')),
});

killer('SG-008 accepts a bare sqlguard-ignore as the explicit acknowledgement', {
  load: mut(AUD, 'const explicit = !!f.explicitOnly;', 'const explicit = false;'),
  invariant: (a) => assert.ok(ids(a, S('-- sqlguard-ignore', 'DROP TABLE old;')).includes('SG-008')),
});

killer('SG-009 stops recognising WHERE true as unbounded', {
  load: mut(AUD, "W(p[0]) === 'TRUE'", "W(p[0]) === 'TRUX'"),
  invariant: (a) => assert.ok(ids(a, S('UPDATE t SET a = 1 WHERE true;')).includes('SG-009')),
});

killer('SG-009 accepts a WHERE inside a sub-select as the statement WHERE', {
  load: mut(AUD, "x.depth === kw.depth && W(x) === 'WHERE'", "W(x) === 'WHERE'"),
  invariant: (a) => assert.ok(ids(a, S('UPDATE t SET a = (SELECT b FROM u WHERE u.id = 1);')).includes('SG-009')),
});

killer('SG-010 lets SET LOCAL survive COMMIT', {
  load: mut(AUD, 'st.lock.l = null;', 'st.lock.l = st.lock.l;'),
  invariant: (a) => assert.ok(ids(a, S('BEGIN;', "SET LOCAL lock_timeout = '5s';", 'COMMIT;', 'BEGIN;', 'ALTER TABLE t ADD COLUMN c int;', 'COMMIT;')).includes('SG-010')),
});

killer('SG-010 treats SET lock_timeout TO DEFAULT as still guarded', {
  load: mut(AUD, "|| W(val) === 'DEFAULT';", '|| false;'),
  invariant: (a) => assert.ok(ids(a, S("SET lock_timeout = '5s';", 'SET lock_timeout TO DEFAULT;', 'ALTER TABLE t ADD COLUMN c int;')).includes('SG-010')),
});

killer('SG-012 counts an index on a different table as covering the foreign key', {
  load: mut(AUD, 'indexes.some((ix) => ix.key === d.tkey && ', 'indexes.some((ix) => '),
  invariant: (a) => assert.ok(ids(a, S('CREATE TABLE c (p int REFERENCES parent (id));', 'CREATE INDEX i ON other (p);')).includes('SG-012')),
});

killer('SG-013 flags timestamp WITH TIME ZONE', {
  load: mut(AUD, "W(toks[j + 1]) === 'TIME' && W(toks[j + 2]) === 'ZONE'", "W(toks[j + 1]) === 'TIMES' && W(toks[j + 2]) === 'ZONE'"),
  invariant: (a) => assert.ok(!ids(a, S('CREATE TABLE t (c timestamp with time zone);')).includes('SG-013')),
});

killer('SG-014 mistakes count(*) for a select-list star', {
  load: mut(AUD, "isPunct(prev, '.')) starItem = true;", "isPunct(prev, '.') || isPunct(prev, '(')) starItem = true;"),
  invariant: (a) => assert.ok(!ids(a, S('CREATE VIEW v AS SELECT count(*) FROM t;')).includes('SG-014')),
});

killer('SG-015 flags templated placeholders such as ${DB_PASSWORD}', {
  load: mut(AUD, '!PLACEHOLDER_LITERAL.test(String(v.value).trim())', 'true'),
  invariant: (a) => assert.ok(!ids(a, S("CREATE USER u PASSWORD '${DB_PASSWORD}';")).includes('SG-015')),
});

killer('ignore comments stop covering the line below them', {
  load: mut(AUD, 'dir.line === ln || dir.endLine + 1 === ln', 'dir.line === ln'),
  invariant: (a) => assert.ok(!ids(a, S('-- sqlguard-ignore SG-009', 'DELETE FROM t;')).includes('SG-009')),
});

killer('dialect filter removed (sqlite files get Postgres-only rules)', {
  load: mut(AUD, 'if (!RULE_BY_ID[f.ruleId].dialects.includes(dialect)) continue;', 'if (false) continue;'),
  invariant: (a) => assert.ok(!ids(a, S('CREATE INDEX i ON users (a);'), { dialect: 'sqlite' }).includes('SG-001')),
});

killer('lock summary reports SHARE for DROP INDEX instead of ACCESS EXCLUSIVE', {
  load: mut(AUD, "d.concurrently ? 'SHARE UPDATE EXCLUSIVE' : 'ACCESS EXCLUSIVE', d.concurrently ? 'brief'", "d.concurrently ? 'SHARE UPDATE EXCLUSIVE' : 'SHARE', d.concurrently ? 'brief'"),
  invariant: (a) => assert.equal(a.audit(S('DROP INDEX i;')).highestLock, 'ACCESS EXCLUSIVE'),
});

// ---------------------------------------------------------------- tokenizer

killer('tokenizer stops nesting block comments', {
  load: mut(PAR, "if (text[j] === '/' && text[j + 1] === '*') {\n          depth++;", "if (false) {\n          depth++;"),
  invariant: (p) => assert.equal(p.tokenize('/* a /* b */ c */ SELECT 1;').tokens[0].text, '/* a /* b */ c */'),
});

killer('tokenizer stops recognising tagged dollar quotes ($fn$ ... $fn$)', {
  load: mut(PAR, 'if (k < n && TAG_START.test(text[k])) {', 'if (false) {'),
  invariant: (p) => assert.equal(p.parseSql('SELECT $fn$ a; b $fn$; SELECT 2;').statements.length, 2),
});

killer('tokenizer loses the backslash escape of E\'...\' strings', {
  load: mut(PAR, '/^e$/i.test(prev.text)', '/^x$/i.test(prev.text)'),
  invariant: (p) => assert.equal(p.parseSql("SELECT E'a\\'b;c';").statements.length, 1),
});

killer('statement splitter splits BEGIN ATOMIC bodies at every semicolon', {
  load: mut(PAR, "t.upper === 'ATOMIC'", "t.upper === 'ATOMIX'"),
  invariant: (p) => assert.equal(p.parseSql('CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; SELECT 2; END; SELECT 3;').statements.length, 2),
});

killer('file-level ignore directives are treated as line directives', {
  load: mut(PAR, 'if (m[1]) {', 'if (false) {'),
  invariant: (p) => assert.deepEqual([...p.parseSql('/* sqlguard-ignore-file SG-011 */ SELECT 1;').directives.file.rules], ['SG-011']),
});

// ---------------------------------------------------------------- Pro

killer('Pro: planFixes rewrites CREATE INDEX inside BEGIN..COMMIT', {
  load: mut(PRO, "else if (f.meta.inTx) skip(f,", "else if (false) skip(f,"),
  invariant: (m) => assert.ok(!m.planFixes(S("SET lock_timeout = '5s';", 'BEGIN;', 'CREATE INDEX i ON t (a);', 'COMMIT;')).patchedText.includes('CONCURRENTLY')),
});

killer('Pro: planFixes puts CONCURRENTLY before INDEX', {
  load: mut(PRO, 'inline(f.meta.insertAt, \' CONCURRENTLY\');', 'inline(f.meta.insertAt - 5, \' CONCURRENTLY\');'),
  invariant: (m) => assert.ok(m.planFixes(S("SET lock_timeout = '5s';", 'CREATE INDEX i ON t (a);')).patchedText.includes('CREATE INDEX CONCURRENTLY i'), 'rewrite position'),
});

killer('Pro: planFixes inserts SET lock_timeout inside a multi-line comment', {
  load: mut(PRO, 'if (!boundaryOk(starts[li]))', 'if (false)'),
  invariant: (m) => assert.equal(m.planFixes('/* header\n   continues */ ALTER TABLE t ADD COLUMN c int;\n').changed, false),
});

killer('Pro: safety score penalty for info findings changes', {
  load: mut(PRO, '{ error: 20, warning: 10, info: 3 }', '{ error: 20, warning: 10, info: 2 }'),
  invariant: (m) => assert.equal(m.scoreFiles([{ file: 'f', result: { counts: { error: 0, warning: 0, info: 1 }, findings: [{ severity: 'info' }], highestLock: 'NONE' } }]).score, 97),
});

killer('Pro: Markdown escaping stops neutralizing HTML angle brackets', {
  load: mut(PRO, '[\\\\`|<>[\\]()*_&!~#]', '[\\\\`|[\\]()*_&!~#]'),
  invariant: (m) => assert.equal(m.escapeMd('<img src=x onerror=alert(1)>'), '\\<img src=x onerror=alert\\(1\\)\\>'),
});

killer('Pro: CSV stops neutralizing a leading =', {
  load: mut(PRO, "'=+-@\\t\\r\\n'.includes(s[0])", "'+-@\\t\\r\\n'.includes(s[0])"),
  invariant: (m) => assert.equal(m.csvCell('=HYPERLINK("http://x")'), '"\'=HYPERLINK(""http://x"")"'),
});

// ---------------------------------------------------------------- license

const reply = (code, body, raw) => async () => ({ statusCode: code, json: body === undefined ? null : body, rawBody: raw !== undefined ? raw : '' });
const mkClient = (m, post, extra = {}) => {
  const clock = { now: T0 };
  const client = new m.PolarLicenseClient({ organizationId: ORG_ID, machineFingerprint: 'm1', nowFn: () => clock.now, post, ...extra });
  return { client, clock };
};

killer('license: a non-JSON 404 no longer clears the Pro cache', {
  load: licMut('this.clear(); // fail closed', 'if (json) this.clear(); // fail closed'),
  invariant: async (m) => {
    let phase = 'grant';
    const { client } = mkClient(m, async () => (phase === 'grant' ? { statusCode: 200, json: GRANT, rawBody: '{}' } : { statusCode: 404, json: null, rawBody: '<html>' }));
    await client.validate(KEY);
    phase = 'deny';
    await client.validate(KEY);
    assert.equal(client.getCachedState(KEY).valid, false);
  },
});

killer('license: a revoked key answer (HTTP 200, status revoked) grants Pro', {
  load: licMut("String(data.status || '').toLowerCase() !== 'granted' || data.disabled === true", 'data.disabled === true'),
  invariant: async (m) => assert.equal((await mkClient(m, reply(200, { ...GRANT, status: 'revoked' })).client.validate(KEY)).valid, false),
});

killer('license: a non-JSON 200 (captive portal) falls back to a grant', {
  load: licMut("if (!json) return this._fallback(trimmed, 'Polar.sh returned a non-JSON response');", "if (!json) return this._grant(trimmed, { status: 'granted', organization_id: this.organizationId }, now);"),
  invariant: async (m) => assert.equal((await mkClient(m, reply(200, undefined, '<html>login</html>')).client.validate(KEY)).valid, false),
});

killer('license: the HMAC check accepts any record (tampered cache accepted)', {
  load: licMut('return a.length === b.length && crypto.timingSafeEqual(a, b);', 'return true;'),
  invariant: async (m) => {
    const { client } = mkClient(m, reply(200, GRANT));
    await client.validate(KEY);
    client.storage.write({ ...client.storage.read(), graceUntil: T0 + 999 * 86400000 });
    assert.equal(client.getCachedState().valid, false);
  },
});

killer('license: the offline grace window grows from 30 to 31 days', {
  load: licMut('const OFFLINE_GRACE_MS = 30 * 24 * 60 * 60 * 1000;', 'const OFFLINE_GRACE_MS = 31 * 24 * 60 * 60 * 1000;'),
  invariant: async (m) => {
    const { client } = mkClient(m, reply(200, GRANT));
    await client.validate(KEY);
    assert.equal(client.storage.read().graceUntil - client.storage.read().validatedAt, 30 * 86400000);
  },
});

killer('license: a placeholder organization id no longer fails closed', {
  load: (mutate) => loadSource(LIC, (s) => (mutate ? swap("if (!isValidUuid(this.organizationId) || this.organizationId.includes('PLACEHOLDER')) {", 'if (false) {')(s) : s)),
  invariant: async (m) => {
    const calls = [];
    const c = new m.PolarLicenseClient({ post: async () => (calls.push(1), { statusCode: 200, json: GRANT, rawBody: '{}' }) });
    assert.equal((await c.validate(KEY)).valid, false);
    assert.equal(calls.length, 0);
  },
});

// ---------------------------------------------------------------- extension

const BADFILE = '/repo/m.sql';
const hostile = 'CREATE INDEX i ON "evil[click](https://evil.example)<img src=x>" (a);\n';
killer('extension: hover Markdown stops escaping the finding message (Markdown injection)', {
  load: extMut('${pro.escapeMd(f.message)}', '${f.message}'),
  invariant: (mk) => {
    const vs = createVsCode({ root: '/repo', docs: [makeDoc(BADFILE, hostile, 'file', 'sql')] });
    const ext = mk(vs);
    ext.activate(vs.context);
    const md = vs.hoverProviders[0].provider.provideHover(makeDoc(BADFILE, hostile, 'file', 'sql'), { line: 0 }).contents.value;
    assert.ok(!/(^|[^\\])\]\(/.test(md) && !/(^|[^\\])</.test(md));
  },
});

killer('extension: the workspace audit command skips the Pro gate', {
  load: extMut("if (!(await requirePro('auditWorkspace'))) return null;", 'if (false) return null;'),
  invariant: async (mk) => {
    const dir = tmpDir('sg-mut-');
    const file = path.join(dir, 'm.sql');
    fs.writeFileSync(file, 'DROP TABLE x;\n');
    const vs = createVsCode({ root: dir, files: [file] });
    mk(vs).activate(vs.context);
    assert.equal(await vs.commands.get('sqlguard.auditWorkspace')(), null);
  },
});

killer('extension: the diff preview command skips the Pro gate', {
  load: extMut("if (!(await requirePro('previewFixDiff'))) return null;", 'if (false) return null;'),
  invariant: async (mk) => {
    const vs = createVsCode({ root: '/repo' });
    mk(vs).activate(vs.context);
    vs.vscode.window.activeTextEditor = { document: makeDoc(BADFILE, 'CREATE INDEX i ON t (a);\n', 'file', 'sql') };
    assert.equal(await vs.commands.get('sqlguard.previewFixDiff')(), null);
  },
});
