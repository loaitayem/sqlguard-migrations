import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { require, tmpDir } from './helpers.mjs';

const pro = require('../src/core/pro-features.js');
const { audit } = require('../src/core/auditor.js');

const S = (...l) => l.join('\n') + '\n';
const fr = (file, text, o) => ({ file, result: audit(text, Object.assign({ file }, o)) });

/** Apply the plan's diff with the real `patch` tool in an empty temp dir and return the resulting bytes as text. */
function applyWithPatch(original, plan, name = 'm.sql') {
  const dir = tmpDir('sg-patch-');
  fs.writeFileSync(path.join(dir, name), original);
  fs.writeFileSync(path.join(dir, 'fix.diff'), plan.diff);
  const r = spawnSync('patch', ['-p1', '-i', 'fix.diff'], { cwd: dir, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.ok(!/fuzz|offset|rej|malformed/i.test(r.stdout + r.stderr), r.stdout + r.stderr);
  return fs.readFileSync(path.join(dir, name), 'utf8');
}

const BASE = [
  '-- header: CREATE INDEX x ON t (a); ALTER TABLE t ADD CONSTRAINT k CHECK (a > 0);',
  'ALTER TABLE orders ADD CONSTRAINT fk FOREIGN KEY (uid) REFERENCES users (id);',
  'CREATE INDEX idx ON orders (uid);',
  "SELECT 'CREATE INDEX z ON t (a)' AS note;",
  'CREATE UNIQUE INDEX u ON orders (a) WHERE a > 0',
].join('\n');

const VARIANTS = {
  LF: BASE + '\n',
  CRLF: (BASE + '\n').replace(/\n/g, '\r\n'),
  BOM: '﻿' + BASE + '\n',
  'no EOL': BASE,
  'CRLF no EOL': BASE.replace(/\n/g, '\r\n'),
  'BOM CRLF': '﻿' + (BASE + '\n').replace(/\n/g, '\r\n'),
};

test('safety score: penalties 20/10/3, floor at 0, grades, workspace mean, worst file, empty workspace', () => {
  const r = (counts, lock = 'NONE') => ({ file: 'f', result: { counts, highestLock: lock, findings: [...Array(counts.error).fill({ severity: 'error' }), ...Array(counts.warning).fill({ severity: 'warning' }), ...Array(counts.info).fill({ severity: 'info' })] } });
  const s = pro.scoreFiles([r({ error: 1, warning: 1, info: 1 })]);
  assert.deepEqual([s.score, s.grade], [67, 'C']);
  assert.equal(pro.scoreFiles([r({ error: 9, warning: 0, info: 0 })]).score, 0);
  assert.equal(pro.scoreFiles([r({ error: 0, warning: 0, info: 0 }), r({ error: 2, warning: 0, info: 0 })]).score, 80);
  assert.equal(pro.scoreFiles([]).score, 100);
  assert.deepEqual([0, 1, 2, 3, 5].map((n) => pro.scoreFiles([r({ error: n, warning: 0, info: 0 })]).grade), ['A', 'B', 'C', 'D', 'F']);
  const two = pro.scoreFiles([{ ...r({ error: 0, warning: 0, info: 0 }), file: 'good.sql' }, { ...r({ error: 2, warning: 0, info: 0 }, 'ACCESS EXCLUSIVE'), file: 'bad.sql' }]);
  assert.deepEqual([two.worst, two.highestLock], ['bad.sql', 'ACCESS EXCLUSIVE']);
  assert.equal(pro.scoreFiles([fr('ok.sql', S('CREATE TABLE t (a int);'))]).score, 100);
});

test('lock summary: highest level overall, files sorted by level, NONE entries omitted', () => {
  const sum = pro.lockSummary([fr('a.sql', S('CREATE TABLE t (a int);')), fr('b.sql', S('CREATE INDEX i ON t (a);')), fr('c.sql', S('DROP TABLE x;'))]);
  assert.equal(sum.highest, 'ACCESS EXCLUSIVE');
  assert.deepEqual(sum.files.map((f) => [f.file, f.level]), [['c.sql', 'ACCESS EXCLUSIVE'], ['b.sql', 'SHARE'], ['a.sql', 'NONE']]);
  assert.equal(sum.files[2].entries.length, 0);
  assert.equal(pro.lockSummary([]).highest, 'NONE');
});

test('planFixes: CREATE INDEX -> CONCURRENTLY, ADD CONSTRAINT -> NOT VALID with a VALIDATE note, SET lock_timeout before the first statement', () => {
  const plan = pro.planFixes(VARIANTS.LF, { file: 'm.sql' });
  assert.equal(plan.changed, true);
  assert.deepEqual(plan.applied.map((a) => a.ruleId).sort(), ['SG-001', 'SG-001', 'SG-003', 'SG-010']);
  const lines = plan.patchedText.split('\n');
  assert.equal(lines[1], "SET lock_timeout = '5s';");
  assert.equal(lines[2], 'ALTER TABLE orders ADD CONSTRAINT fk FOREIGN KEY (uid) REFERENCES users (id) NOT VALID;');
  assert.match(lines[3], /^-- sqlguard: validate in a later step.*ALTER TABLE orders VALIDATE CONSTRAINT fk;$/);
  assert.equal(lines[4], 'CREATE INDEX CONCURRENTLY idx ON orders (uid);');
  assert.equal(lines[5], "SELECT 'CREATE INDEX z ON t (a)' AS note;", 'string literal untouched');
  assert.equal(lines[0], VARIANTS.LF.split('\n')[0], 'comment untouched');
  assert.equal(lines[6], 'CREATE UNIQUE INDEX CONCURRENTLY u ON orders (a) WHERE a > 0');
  assert.match(plan.diff, /^--- a\/m\.sql\n\+\+\+ b\/m\.sql\n@@ /);
  assert.ok(plan.notes.some((n) => /transaction/.test(n)) && plan.notes.some((n) => /VALIDATE CONSTRAINT/.test(n)));
});

test('planFixes: the real patch tool reproduces patchedText byte-for-byte for LF, CRLF, BOM, no-EOL, CRLF no-EOL and BOM+CRLF files', () => {
  for (const [name, text] of Object.entries(VARIANTS)) {
    const plan = pro.planFixes(text, { file: 'm.sql' });
    assert.equal(plan.changed, true, name);
    assert.equal(applyWithPatch(text, plan), plan.patchedText, name);
    if (name.includes('CRLF')) assert.ok(!/[^\r]\n/.test(plan.patchedText), `${name}: every newline stays CRLF`);
    if (name.includes('no EOL')) assert.ok(!plan.patchedText.endsWith('\n'), name);
    if (name.includes('BOM')) assert.ok(plan.patchedText.startsWith('﻿') && !plan.patchedText.slice(1).includes('﻿'), `${name}: exactly one BOM, at the start`);
    assert.ok(plan.patchedText.includes('CREATE INDEX CONCURRENTLY idx') && plan.patchedText.includes('NOT VALID;'), name);
  }
});

test('planFixes: idempotent on every variant, and the fixed file has no SG-001/SG-003/SG-010 findings left', () => {
  for (const [name, text] of Object.entries(VARIANTS)) {
    const once = pro.planFixes(text, { file: 'm.sql' });
    const twice = pro.planFixes(once.patchedText, { file: 'm.sql' });
    assert.equal(twice.changed, false, name);
    assert.equal(twice.patchedText, once.patchedText, name);
    assert.equal(twice.diff, '');
    const left = audit(once.patchedText).findings.map((f) => f.ruleId);
    for (const id of ['SG-001', 'SG-003', 'SG-010', 'SG-002']) assert.ok(!left.includes(id), `${name}: ${id}`);
  }
});

test('planFixes: a BOM file whose very first line is the statement keeps the BOM first and patch applies it', () => {
  for (const eol of ['\n', '\r\n']) {
    const text = '﻿CREATE INDEX i ON t (a);' + eol + 'SELECT 1;' + eol;
    const plan = pro.planFixes(text, { file: 'm.sql' });
    assert.equal(plan.patchedText.startsWith("﻿SET lock_timeout = '5s';"), true);
    assert.equal(applyWithPatch(text, plan), plan.patchedText);
    assert.equal(pro.planFixes(plan.patchedText).changed, false);
  }
});

test('planFixes: multiple distant hunks, and an edit on the last line with no trailing newline, apply cleanly with patch', () => {
  const filler = Array.from({ length: 40 }, (_, i) => `SELECT ${i};`);
  const far = ["SET lock_timeout = '5s';", 'CREATE INDEX a ON t (x);', ...filler, 'CREATE INDEX b ON t (y);', ...filler, 'ALTER TABLE t ADD CONSTRAINT c CHECK (z > 0);'].join('\n');
  const plan = pro.planFixes(far, { file: 'm.sql' });
  assert.equal((plan.diff.match(/^@@ /gm) || []).length >= 3, true);
  assert.equal(applyWithPatch(far, plan), plan.patchedText);
  assert.ok(plan.patchedText.endsWith('-- sqlguard: validate in a later step (SHARE UPDATE EXCLUSIVE, writes continue): ALTER TABLE t VALIDATE CONSTRAINT c;'));
  const last = "SET lock_timeout = '5s';\nCREATE INDEX i ON t (a)";
  const p2 = pro.planFixes(last, { file: 'm.sql' });
  assert.equal(p2.patchedText, "SET lock_timeout = '5s';\nCREATE INDEX CONCURRENTLY i ON t (a)");
  assert.equal(applyWithPatch(last, p2), p2.patchedText);
});

test('planFixes: nothing to fix means no diff and untouched text; syntax errors (SG-000) plan nothing', () => {
  const ok = "SET lock_timeout = '5s';\nCREATE INDEX CONCURRENTLY i ON t (a);\n";
  const none = pro.planFixes(ok);
  assert.deepEqual([none.changed, none.diff, none.patchedText], [false, '', ok]);
  const broken = pro.planFixes("CREATE INDEX i ON t (a);\nSELECT 'oops;\n");
  assert.equal(broken.changed, false);
  assert.match(broken.notes.join(' '), /SG-000/);
  assert.equal(pro.planFixes('CREATE INDEX i ON t (a);', { dialect: 'sqlite' }).changed, false);
});

test('planFixes: keywords inside comments, strings, quoted names and dollar bodies are never rewritten', () => {
  const sql = S(
    "SET lock_timeout = '5s';",
    '-- CREATE INDEX a ON t (x);',
    '/* ALTER TABLE t ADD CONSTRAINT c CHECK (a > 0); */',
    "INSERT INTO notes VALUES ('CREATE INDEX b ON t (x); ALTER TABLE t ADD CONSTRAINT c CHECK (a > 0);');",
    'CREATE FUNCTION f() RETURNS void AS $$ CREATE INDEX c ON t (x); $$ LANGUAGE sql;',
    'SELECT "CREATE INDEX d ON t (x)";'
  );
  const plan = pro.planFixes(sql);
  assert.deepEqual([plan.changed, plan.patchedText], [false, sql]);
});

test('planFixes: CREATE INDEX inside BEGIN..COMMIT is never rewritten to CONCURRENTLY, ON ONLY and DROP INDEX are skipped with a reason', () => {
  const sql = S("SET lock_timeout = '5s';", 'BEGIN;', 'CREATE INDEX i ON t (a);', 'COMMIT;', 'CREATE INDEX p ON ONLY parent (a);', 'DROP INDEX old;');
  const plan = pro.planFixes(sql);
  assert.equal(plan.changed, false);
  assert.equal(plan.patchedText.includes('CONCURRENTLY'), false);
  assert.equal(plan.skipped.length, 3);
  assert.ok(plan.skipped.every((s) => s.ruleId === 'SG-001' && s.reason.length > 10));
  const mixed = pro.planFixes(S("SET lock_timeout = '5s';", 'BEGIN;', 'CREATE INDEX i ON t (a);', 'COMMIT;', 'CREATE INDEX j ON t (b);'));
  assert.equal(mixed.patchedText.split('\n')[2], 'CREATE INDEX i ON t (a);');
  assert.equal(mixed.patchedText.split('\n')[4], 'CREATE INDEX CONCURRENTLY j ON t (b);');
});

test('planFixes: NOT VALID goes after the last token of each constraint, also in multi-line and multi-action statements, with one note per statement', () => {
  const sql = S("SET lock_timeout = '5s';", 'ALTER TABLE o', '  ADD CONSTRAINT a FOREIGN KEY (u) REFERENCES users (id) ON DELETE CASCADE,', '  ADD CONSTRAINT b CHECK (n > 0)', ';', 'SELECT 1;');
  const plan = pro.planFixes(sql);
  assert.equal(plan.patchedText.includes('ON DELETE CASCADE NOT VALID,'), true);
  assert.equal(plan.patchedText.includes('CHECK (n > 0) NOT VALID\n;'), true);
  assert.equal((plan.patchedText.match(/-- sqlguard: validate/g) || []).length, 1);
  assert.ok(plan.patchedText.includes('VALIDATE CONSTRAINT a; ALTER TABLE o VALIDATE CONSTRAINT b;'));
  assert.equal(audit(plan.patchedText).findings.some((f) => f.ruleId === 'SG-003'), false);
});

test('planFixes: a hostile constraint name cannot break out of the one-line note and no comment is placed inside a multi-line literal', () => {
  const sql = "SET lock_timeout = '5s';\nALTER TABLE t ADD CONSTRAINT \"x\n; DROP TABLE users; --\" CHECK (a > 0); SELECT 'two\nlines';\n";
  const plan = pro.planFixes(sql);
  const note = plan.patchedText.split('\n').filter((l) => l.startsWith('-- sqlguard'));
  assert.ok(note.length <= 1);
  assert.equal(audit(plan.patchedText).findings.filter((f) => f.ruleId === 'SG-008').length, 0, 'the DROP stayed inside the quoted name');
  assert.ok(plan.patchedText.includes("'two\nlines'"));
  assert.equal(pro.planFixes(plan.patchedText).changed, false);
});

test('planFixes: SET lock_timeout is placed after the header comments, skipped when the first statement shares a multi-line comment, and when the file already manipulates lock_timeout', () => {
  const head = pro.planFixes(S('-- 001 add column', '', 'ALTER TABLE t ADD COLUMN c int;'));
  assert.deepEqual(head.patchedText.split('\n').slice(0, 4), ['-- 001 add column', '', "SET lock_timeout = '5s';", 'ALTER TABLE t ADD COLUMN c int;']);
  const inComment = pro.planFixes('/* header\n   continues */ ALTER TABLE t ADD COLUMN c int;\n');
  assert.equal(inComment.changed, false);
  assert.match(inComment.skipped[0].reason, /multi-line comment/);
  const touched = pro.planFixes(S('ALTER TABLE t ADD COLUMN c int;', 'SET lock_timeout = 0;'));
  assert.equal(touched.changed, false);
  assert.match(touched.skipped[0].reason, /lock_timeout/);
  const bare = pro.planFixes('ALTER TABLE t ADD COLUMN c int;');
  assert.equal(bare.patchedText, "SET lock_timeout = '5s';\nALTER TABLE t ADD COLUMN c int;");
});

test('planFixes: findings silenced by an ignore comment or the ignoreRules setting are not rewritten', () => {
  const sql = S("SET lock_timeout = '5s';", '-- sqlguard-ignore SG-001', 'CREATE INDEX i ON t (a);');
  assert.equal(pro.planFixes(sql).changed, false);
  assert.equal(pro.planFixes(S('CREATE INDEX i ON t (a);'), { ignoreRules: ['SG-001', 'SG-010'] }).changed, false);
});

// ---------------------------------------------------------------- exporters

test('SARIF 2.1.0: schema, 16 rules, 1-based regions, level mapping, stable fingerprints, encoded URIs, lock property', () => {
  const sql = S('CREATE INDEX i ON users (a);', "UPDATE t SET a = 'x';", 'SELECT 1; -- x');
  const files = [fr('db/my migrations/001 é.sql', sql)];
  const s = pro.toSarif(files);
  assert.equal(s.version, '2.1.0');
  assert.match(s.$schema, /sarif-2\.1\.0/);
  assert.equal(s.runs[0].tool.driver.rules.length, 16);
  assert.equal(s.runs[0].tool.driver.name, 'SQLGuard');
  const r = s.runs[0].results;
  const idx = r.find((x) => x.ruleId === 'SG-001');
  assert.equal(idx.level, 'warning');
  assert.equal(r.find((x) => x.ruleId === 'SG-009').level, 'error');
  assert.equal(r.find((x) => x.ruleId === 'SG-011').level, 'note');
  assert.deepEqual(idx.locations[0].physicalLocation.region, { startLine: 1, startColumn: 1, endLine: 1, endColumn: 13 });
  assert.equal(idx.locations[0].physicalLocation.artifactLocation.uri, 'db/my%20migrations/001%20%C3%A9.sql');
  assert.equal(idx.properties.lock, 'SHARE');
  assert.equal(s.runs[0].tool.driver.rules[idx.ruleIndex].id, 'SG-001');
  assert.deepEqual(pro.toSarif(files), s);
  assert.equal(JSON.parse(JSON.stringify(s)).runs[0].results.length, r.length);
});

test('CSV: RFC 4180 quoting with CRLF rows, header, and every formula-leading cell neutralized while plain numbers stay numbers', () => {
  const csv = pro.toCsv([fr('=cmd|\' /C calc\'!A0.sql', S('DROP TABLE "a,b";'))]);
  const rows = csv.split('\r\n');
  assert.equal(rows[0], 'file,line,column,rule,category,severity,lock,message,help');
  assert.ok(csv.endsWith('\r\n'));
  assert.ok(rows[1].startsWith("'=cmd|' /C calc'!A0.sql,1,1,"), rows[1]);
  assert.ok(/"[^"]*a,b[^"]*"/.test(rows[1]));
  for (const v of ['=1+1', '+1+1', '-1+2', '@SUM(A1)', '\tx', '\rx', ' =x', '​=x']) assert.equal(pro.neutralizeFormula(v)[0], "'", JSON.stringify(v));
  for (const v of ['42', '-3.5', '1e5', '', 'plain']) assert.equal(pro.neutralizeFormula(v), v);
  assert.equal(pro.csvCell('a"b'), '"a""b"');
  assert.equal(pro.csvCell(null), '');
});

test('Markdown: escapeMd neutralizes HTML, links, images, pipes, headings, emphasis and newlines; the report shows score, lock level and escaped names', () => {
  const nasty = '<img src=x onerror=alert(1)> [click](https://evil.example) ![i](x) | a\n# h **b** _i_ `c` ~s~ &amp;';
  const esc = pro.escapeMd(nasty);
  for (const bad of [/(^|[^\\])</, /(^|[^\\])>/, /(^|[^\\])\[/, /(^|[^\\])\]/, /(^|[^\\])\(/, /(^|[^\\])\|/, /(^|[^\\])!/, /(^|[^\\])\*/, /(^|[^\\])_/, /(^|[^\\])`/, /(^|[^\\])#/, /\n/]) assert.equal(bad.test(esc), false, String(bad));
  assert.equal(pro.escapeMd(null), '');
  const md = pro.toMarkdown([fr('[x](https://evil.example)/<b>.sql', S('DROP TABLE a;', 'CREATE INDEX i ON t (a);'))]);
  assert.match(md, /^# SQLGuard report/);
  assert.match(md, /\*\*Migration Safety Score:\*\* \d+\/100 \(\w\)/);
  assert.match(md, /\*\*Highest lock level requested:\*\* ACCESS EXCLUSIVE/);
  assert.ok(md.includes('\\[x\\]\\(https://evil.example\\)/\\<b\\>.sql'));
  assert.ok(!/(^|[^\\])<b>/.test(md));
});

test('exporters never contain a hardcoded secret value that SG-015 found', () => {
  const secret = 'Zx9-' + 'hunter2-s3cr3t';
  const files = [fr('m.sql', S(`CREATE USER bob PASSWORD '${secret}';`))];
  for (const out of [JSON.stringify(pro.toSarif(files)), pro.toCsv(files), pro.toMarkdown(files)]) {
    assert.ok(out.includes('SG-015'));
    assert.equal(out.includes(secret), false);
  }
});
