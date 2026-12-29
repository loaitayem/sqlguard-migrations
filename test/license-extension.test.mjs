import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { read, require, tmpDir, ORG_ID, KEY, loadLicense, startPolar, GRANTED, createVsCode, makeDoc, loadExtension, countNetworkCalls } from './helpers.mjs';

const pkg = JSON.parse(read('package.json'));

const real = require('../src/core/license.js');
const lic = loadLicense();
const DAY = 86400000;
const T0 = Date.UTC(2026, 11, 14, 12);
const GRANT = { id: 'lic_1', organization_id: ORG_ID, status: 'granted', expires_at: null };

function clientWith(post, extra = {}) {
  const calls = [];
  const clock = { now: T0 };
  const client = new lic.PolarLicenseClient({ organizationId: ORG_ID, machineFingerprint: 'machine-A', nowFn: () => clock.now, post: async (u, b) => (calls.push({ u, b }), post(u, b)), ...extra });
  return { client, calls, clock };
}
const reply = (code, body, raw) => async () => ({ statusCode: code, json: body === undefined ? null : body, rawBody: raw !== undefined ? raw : body === undefined ? '' : JSON.stringify(body) });

// ---------------------------------------------------------------- license

test('license: the shipped build has placeholders and fails closed with zero network calls', async () => {
  const calls = [];
  const c = new real.PolarLicenseClient({ post: async () => (calls.push(1), { statusCode: 200, json: GRANT }) });
  assert.equal(real.DEFAULT_ORGANIZATION_ID, 'POLAR_ORG_ID_PLACEHOLDER');
  assert.match(real.DEFAULT_CHECKOUT_URL, /POLAR_CHECKOUT_PLACEHOLDER/);
  const r = await c.validate(KEY);
  assert.deepEqual([r.valid, r.status, calls.length], [false, 'misconfigured', 0]);
  assert.equal(real.checkFeatureAccess('exportReport', r).allowed, false);
});

test('license: a grant sends exactly { key, organization_id } to the validate endpoint and caches a signed record without the key', async () => {
  const { client, calls } = clientWith(reply(200, GRANT));
  const r = await client.validate(`  ${KEY}  `);
  assert.deepEqual([r.valid, r.tier, r.status], [true, 'pro', 'granted']);
  assert.deepEqual(calls[0].b, { key: KEY, organization_id: ORG_ID });
  assert.match(calls[0].u, /\/v1\/customer-portal\/license-keys\/validate$/);
  const rec = client.storage.read();
  assert.ok(rec.hmac && !JSON.stringify(rec).includes(KEY));
  assert.equal(rec.graceUntil - rec.validatedAt, 30 * DAY);
});

test('license: ensureFresh uses the cache for 24h, then revalidates; an unreachable server falls back to the 30-day signed cache', async () => {
  let mode = 'ok';
  const { client, calls, clock } = clientWith(async () => {
    if (mode === 'down') throw new Error('ECONNREFUSED');
    return { statusCode: 200, json: GRANT, rawBody: '{}' };
  });
  await client.validate(KEY);
  clock.now = T0 + DAY / 2;
  assert.equal((await client.ensureFresh(KEY)).status, 'offline_grace');
  assert.equal(calls.length, 1);
  clock.now = T0 + 2 * DAY;
  mode = 'down';
  const off = await client.ensureFresh(KEY);
  assert.deepEqual([off.valid, off.status, off.offline], [true, 'offline_grace', true]);
  clock.now = T0 + 31 * DAY;
  assert.equal((await client.ensureFresh(KEY)).valid, false);
  assert.equal(client.getCachedState(KEY).status, 'grace_expired');
});

test('license: a tampered cache, another machine, a wrong key and a clock set far back are all rejected', async () => {
  const { client, clock } = clientWith(reply(200, GRANT));
  await client.validate(KEY);
  const rec = client.storage.read();
  client.storage.write({ ...rec, tier: 'enterprise' });
  assert.equal(client.getCachedState().valid, false);
  client.storage.write({ ...rec, graceUntil: rec.graceUntil + 99 * DAY });
  assert.equal(client.getCachedState().valid, false);
  client.storage.write(rec);
  assert.equal(client.getCachedState(KEY).valid, true);
  assert.equal(client.getCachedState('other-key-123').status, 'key_mismatch');
  clock.now = T0 - 3 * DAY;
  assert.equal(client.getCachedState(KEY).status, 'clock_skew');
  const other = new lic.PolarLicenseClient({ organizationId: ORG_ID, machineFingerprint: 'machine-B', storage: { read: () => rec, write() {}, clear() {} }, nowFn: () => T0 });
  assert.equal(other.getCachedState().valid, false);
});

test('license: a 404/403/401/400 with an HTML (non-JSON) body clears the Pro cache; JSON 404 too', async () => {
  for (const code of [404, 403, 401, 400]) {
    let phase = 'grant';
    const { client } = clientWith(async () => (phase === 'grant' ? { statusCode: 200, json: GRANT, rawBody: '{}' } : { statusCode: code, json: null, rawBody: '<html>nope</html>' }));
    await client.validate(KEY);
    assert.equal(client.getCachedState(KEY).valid, true);
    phase = 'deny';
    const r = await client.validate(KEY);
    assert.equal(r.valid, false, String(code));
    assert.equal(client.getCachedState(KEY).valid, false, `cache survived a non-JSON ${code}`);
    assert.equal(client.storage.read(), null);
  }
  let phase = 'grant';
  const { client } = clientWith(async () => (phase === 'grant' ? { statusCode: 200, json: GRANT, rawBody: '{}' } : { statusCode: 404, json: { detail: 'gone' }, rawBody: '{"detail":"gone"}' }));
  await client.validate(KEY);
  phase = 'deny';
  assert.equal((await client.validate(KEY)).message, 'gone');
  assert.equal(client.storage.read(), null);
});

test('license: a non-JSON 200 (captive portal) never grants; 5xx and 429 keep the existing cache and never grant alone', async () => {
  const none = clientWith(reply(200, undefined, '<html>login</html>'));
  assert.equal((await none.client.validate(KEY)).valid, false);
  assert.equal(none.client.storage.read(), null);
  for (const code of [500, 503, 429]) {
    let phase = 'grant';
    const { client } = clientWith(async () => (phase === 'grant' ? { statusCode: 200, json: GRANT, rawBody: '{}' } : { statusCode: code, json: null, rawBody: '' }));
    await client.validate(KEY);
    phase = 'err';
    const r = await client.validate(KEY);
    assert.deepEqual([r.valid, r.status], [true, 'offline_grace']);
    assert.ok(client.storage.read());
    assert.equal((await clientWith(reply(code)).client.validate(KEY)).valid, false);
  }
});

test('license: revoked, disabled, wrong-org, expired and unparseable-expiry answers are not granted and clear the cache', async () => {
  for (const body of [{ ...GRANT, status: 'revoked' }, { ...GRANT, disabled: true }, { ...GRANT, organization_id: 'someone-else' }, { ...GRANT, expires_at: '2020-01-01T00:00:00Z' }, { ...GRANT, expires_at: 'not a date' }]) {
    const { client } = clientWith(reply(200, body));
    client.storage.write({ stale: true });
    assert.equal((await client.validate(KEY)).valid, false, JSON.stringify(body));
    assert.equal(client.storage.read(), null);
  }
  assert.equal((await clientWith(reply(200, GRANT)).client.validate('abc')).status, 'invalid');
});

test('license: feature gate separates free and Pro features, rechecking expiry, skew and grace on every call', () => {
  const st = { valid: true, tier: 'pro', status: 'granted', validatedAt: T0, graceUntil: T0 + 30 * DAY, expiresAt: T0 + 5 * DAY };
  for (const f of real.FREE_FEATURES) assert.equal(real.checkFeatureAccess(f, null).allowed, true, f);
  for (const f of real.PRO_FEATURES) {
    assert.equal(real.checkFeatureAccess(f, null).allowed, false, f);
    assert.equal(real.checkFeatureAccess(f, st, T0 + DAY).allowed, true, f);
    assert.equal(real.checkFeatureAccess(f, st, T0 + 6 * DAY).allowed, false, `${f} expired`);
    assert.equal(real.checkFeatureAccess(f, { ...st, expiresAt: null }, T0 + 31 * DAY).allowed, false, `${f} grace`);
    assert.equal(real.checkFeatureAccess(f, st, T0 - 3 * DAY).allowed, false, `${f} skew`);
  }
  assert.deepEqual([...real.PRO_FEATURES].sort(), ['auditWorkspace', 'exportReport', 'previewFixDiff', 'safetyScore']);
  assert.equal(real.checkFeatureAccess('mystery', st, T0).allowed, false);
});

test('license: the real HTTP client talks to a local server, refuses plain http to a non-loopback host, and reports timeouts as errors', async () => {
  const polar = await startPolar(() => GRANTED());
  try {
    const l = loadLicense(polar.base);
    const c = new l.PolarLicenseClient({});
    assert.equal((await c.validate(KEY)).valid, true);
    assert.deepEqual(polar.calls[0].body, { key: KEY, organization_id: ORG_ID });
    await assert.rejects(() => real.postJson('http://example.com/x', {}), /must use https/);
  } finally {
    await polar.close();
  }
  const html = await startPolar(() => ({ status: 404, body: '<html>404</html>', headers: { 'content-type': 'text/html' } }));
  try {
    const c = new (loadLicense(html.base).PolarLicenseClient)({});
    assert.equal((await c.validate(KEY)).valid, false);
    assert.equal(c.storage.read(), null);
  } finally {
    await html.close();
  }
});

const F = '/repo/db/001.sql';
const BAD = 'CREATE INDEX i ON users (email);\nDELETE FROM sessions;\n';
const setup = (o = {}) => {
  const vs = createVsCode({ root: '/repo', ...o });
  return { vs, ext: loadExtension(vs) };
};
const sqlDoc = (p = F, text = BAD) => makeDoc(p, text, 'file', 'sql');

test('extension: activation registers exactly the declared commands, a hover provider and the status bar; the README lists every command', () => {
  const { vs, ext } = setup();
  ext.activate(vs.context);
  assert.deepEqual([...vs.commands.keys()].sort(), pkg.contributes.commands.map((c) => c.command).sort());
  assert.equal(pkg.contributes.commands.length, 5);
  assert.equal(vs.hoverProviders.length, 1);
  assert.equal(vs.status.text, '$(shield) SQLGuard');
  for (const c of pkg.contributes.commands) assert.ok(read('docs/EARLIER-README.md').includes(c.title), c.title);
});

test('extension: SQL files get diagnostics with code, source, severity and range; other files and non-file schemes are ignored', () => {
  const other = makeDoc('/repo/notes.txt', BAD);
  const remote = makeDoc(F, BAD, 'git', 'sql');
  const byExt = makeDoc('/repo/db/002.sql', 'DROP TABLE x;\n', 'file', 'plaintext');
  const { vs, ext } = setup({ docs: [sqlDoc(), other, remote, byExt] });
  ext.activate(vs.context);
  const d = vs.diagStore.get(F);
  for (const c of ['SG-001', 'SG-009', 'SG-010']) assert.ok(d.some((x) => x.code === c), c);
  assert.ok(d.every((x) => x.source === 'SQLGuard'));
  assert.equal(d.find((x) => x.code === 'SG-009').severity, 0);
  assert.equal(d.find((x) => x.code === 'SG-009').range.start.line, 1);
  assert.equal(d.find((x) => x.code === 'SG-001').severity, 1);
  assert.ok(vs.diagStore.get('/repo/db/002.sql').some((x) => x.code === 'SG-008'));
  assert.equal(vs.diagStore.has('/repo/notes.txt'), false);
  vs.listeners.change.forEach((cb) => cb({ document: sqlDoc(F, "SET lock_timeout = '5s';\nSET statement_timeout = '1s';\nSELECT 1;\n") }));
  assert.deepEqual(vs.diagStore.get(F), []);
  vs.listeners.close.forEach((cb) => cb(sqlDoc()));
  assert.equal(vs.diagStore.has(F), false);
});

test('extension: sqlguard.enable=false, ignoreRules and dialect settings are honored', () => {
  const off = setup({ docs: [sqlDoc()], config: { enable: false } });
  off.ext.activate(off.vs.context);
  assert.equal(off.vs.diagStore.size, 0);
  const ign = setup({ docs: [sqlDoc()], config: { ignoreRules: ['SG-001', 'SG-010'] } });
  ign.ext.activate(ign.vs.context);
  assert.ok(!ign.vs.diagStore.get(F).some((x) => x.code === 'SG-001' || x.code === 'SG-010'));
  const lite = setup({ docs: [sqlDoc()], config: { dialect: 'sqlite' } });
  lite.ext.activate(lite.vs.context);
  assert.deepEqual(lite.vs.diagStore.get(F).map((x) => x.code), ['SG-009']);
});

test('extension: hover text is escaped, so hostile table names and constraint names cannot inject Markdown or HTML', () => {
  const evil = 'DELETE FROM "evil[click](https://evil.example)<img src=x onerror=alert(1)>";\nALTER TABLE "a[b](http://x)<script>" ADD CONSTRAINT c CHECK (n > 0);\n';
  const doc = sqlDoc(F, evil);
  const { vs, ext } = setup({ docs: [doc] });
  ext.activate(vs.context);
  const provider = vs.hoverProviders[0].provider;
  const md = provider.provideHover(doc, { line: 0 }).contents.value;
  assert.ok(md.includes('SG-009'));
  assert.ok(!/(^|[^\\])</.test(md) && !/(^|[^\\])\[/.test(md) && !/(^|[^\\])\]\(/.test(md));
  const md2 = provider.provideHover(doc, { line: 1 }).contents.value;
  assert.ok(md2.includes('SG-003') && md2.includes('Lock: '));
  assert.ok(!/(^|[^\\])</.test(md2) && !/(^|[^\\])\]\(/.test(md2));
  assert.equal(provider.provideHover(makeDoc('/repo/x.txt', evil), { line: 0 }), null);
  assert.equal(provider.provideHover(sqlDoc(F, 'SELECT 1;\n'), { line: 0 }), null);
  assert.ok(ext._internals.hoverMarkdown([{ ruleId: 'SG-001', severity: 'warning', message: '<b>x</b>', help: '[a](b)', lock: '*SHARE*' }]).includes('\\<b\\>'));
});

test('extension: every Pro command is gated before it does anything, writes nothing and offers to buy or enter a key', async () => {
  const dir = tmpDir('sg-ws-');
  const file = path.join(dir, 'm.sql');
  fs.writeFileSync(file, BAD);
  const { vs, ext } = setup({ root: dir, files: [file], docs: [sqlDoc(file)] });
  ext.activate(vs.context);
  vs.vscode.window.activeTextEditor = { document: sqlDoc(file) };
  for (const id of ['sqlguard.auditWorkspace', 'sqlguard.exportReport', 'sqlguard.previewFixDiff']) {
    const before = vs.log.info.length;
    assert.equal(await vs.commands.get(id)(), null, id);
    assert.match(vs.log.info.at(-1), /requires a SQLGuard Pro license key/);
    assert.equal(vs.log.info.length, before + 1);
  }
  assert.equal(vs.log.opened.length, 0);
  assert.deepEqual(fs.readdirSync(dir), ['m.sql']);
  vs.q.info.push('Get Pro ($19)');
  await vs.commands.get('sqlguard.auditWorkspace')();
  assert.equal(vs.log.external.length, 0, 'placeholder checkout URL is never opened');
  assert.match(vs.log.warn.at(-1), /checkout link is not configured/);
});

test('extension: Pro flow against a local license server (activate, workspace audit, 3 export formats, diff preview, no files edited, removal)', async () => {
  const polar = await startPolar(() => GRANTED());
  try {
    const dir = tmpDir('sg-ws-');
    const file = path.join(dir, 'm.sql');
    fs.writeFileSync(file, 'CREATE INDEX i ON users (email);\nALTER TABLE o ADD CONSTRAINT c CHECK (n > 0);\n');
    const bad = path.join(dir, 'bad.sql');
    fs.writeFileSync(bad, 'DROP TABLE x;\n');
    const vs = createVsCode({ root: dir, files: [file, bad], docs: [sqlDoc(file, fs.readFileSync(file, 'utf8'))] });
    const ext = loadExtension(vs, { licenseSource: loadLicense(polar.base) });
    ext.activate(vs.context);
    vs.q.pick.push('Enter license key');
    vs.q.input.push(`  ${KEY} `);
    const st = await vs.commands.get('sqlguard.activateLicense')();
    assert.equal(st.valid, true);
    assert.equal(vs.status.text, '$(shield) SQLGuard Pro');
    assert.equal(vs.secretStore.get('sqlguard.licenseKey'), KEY);
    assert.ok(!JSON.stringify([...vs.stateStore.values()]).includes(KEY));
    const ws = await vs.commands.get('sqlguard.auditWorkspace')();
    assert.equal(ws.health.files.length, 2);
    assert.equal(ws.locks.highest, 'ACCESS EXCLUSIVE');
    assert.match(vs.log.info.at(-1), /safety score \d+\/100 \(\w\) across 2 file\(s\).*Highest lock level requested: ACCESS EXCLUSIVE/);
    for (const [label, ext2, check] of [['SARIF 2.1.0 (.sarif)', 'sarif', (t) => assert.equal(JSON.parse(t).version, '2.1.0')], ['CSV (.csv)', 'csv', (t) => assert.ok(t.startsWith('file,line,column'))], ['Markdown (.md)', 'md', (t) => assert.match(t, /^# SQLGuard report/)]]) {
      const out = path.join(dir, `r.${ext2}`);
      vs.q.pick.push(label);
      vs.q.save.push({ scheme: 'file', fsPath: out });
      assert.equal(await vs.commands.get('sqlguard.exportReport')(), out);
      check(fs.readFileSync(out, 'utf8'));
    }
    const before = fs.readFileSync(file, 'utf8');
    vs.vscode.window.activeTextEditor = { document: sqlDoc(file, before) };
    const plan = await vs.commands.get('sqlguard.previewFixDiff')();
    assert.equal(plan.changed, true);
    assert.equal(vs.log.opened[0].languageId, 'diff');
    assert.ok(vs.log.opened[0].getText().includes('+CREATE INDEX CONCURRENTLY i ON users (email);'));
    assert.equal(fs.readFileSync(file, 'utf8'), before, 'dry run only');
    vs.vscode.window.activeTextEditor = { document: makeDoc('/repo/x.txt', 'x', 'file', 'plaintext') };
    assert.equal(await vs.commands.get('sqlguard.previewFixDiff')(), null);
    assert.match(vs.log.warn.at(-1), /open a SQL migration file/);
    vs.q.pick.push('Remove license from this machine');
    await vs.commands.get('sqlguard.activateLicense')();
    assert.equal(vs.secretStore.has('sqlguard.licenseKey'), false);
    assert.equal(vs.status.text, '$(shield) SQLGuard');
  } finally {
    await polar.close();
  }
});

test('extension: Free mode (activation, diagnostics, hover, audit command) makes zero network calls', async () => {
  const doc = sqlDoc();
  const { vs, ext } = setup({ docs: [doc] });
  const counts = await countNetworkCalls(async () => {
    ext.activate(vs.context);
    vs.hoverProviders[0].provider.provideHover(doc, { line: 0 });
    vs.vscode.window.activeTextEditor = { document: doc };
    await vs.commands.get('sqlguard.auditActive')();
    await new Promise((r) => setImmediate(r));
  });
  assert.deepEqual(counts, { https: 0, http: 0, net: 0, fetch: 0 });
  assert.match(vs.log.info.at(-1), /SQLGuard: \d+ errors?, \d+ warnings?, \d+ info/);
});

const PRO = require('../src/core/pro-features.js');
const { audit } = require('../src/core/auditor.js');
const plan = (sql, o) => PRO.planFixes(sql, o);

test('repair: syntax validity is independent of an ignored SG-000, and a constraint inside BEGIN keeps its text', () => {
  assert.equal(plan('CREATE RULE r AS ON INSERT TO t DO ALSO (SELECT 1;\nCREATE INDEX i ON u(a);', { ignoreRules: ['SG-000'] }).changed, false);
  const sql = "SET lock_timeout = '5s';\nBEGIN;\nALTER TABLE t ADD CONSTRAINT c CHECK (a > 0);\nCOMMIT;\n";
  assert.equal(plan(sql).changed, false);
  assert.ok(plan(sql).skipped.some((x) => x.ruleId === 'SG-003'));
});

test('repair: the validation note keeps the quoting of the original identifiers', () => {
  const out = plan("SET lock_timeout = '5s';\nALTER TABLE s.\"Item Stock\" ADD CONSTRAINT \"Qty Check\" CHECK (q > 0);\n").patchedText;
  assert.ok(out.includes('ALTER TABLE s."Item Stock" VALIDATE CONSTRAINT "Qty Check";'));
});

test('repair: SQLite [bracket] identifiers stay opaque and the view warning names SQLite behaviour', () => {
  assert.equal(audit('SELECT [a;b] FROM t; SELECT 2;', { dialect: 'sqlite' }).statementCount, 2);
  const f = audit('CREATE VIEW v AS SELECT t.* FROM t;', { dialect: 'sqlite' }).findings.find((x) => x.ruleId === 'SG-014');
  assert.doesNotMatch(f.message, /freezes/);
});

test('repair: a benefit-bound client sends benefit_id, rejects other benefits and ignores caches bound elsewhere', async () => {
  const B = '223e4567-e89b-12d3-a456-426614174111';
  const { client, calls } = clientWith(reply(200, { ...GRANT, benefit_id: B }), { benefitId: B });
  assert.equal((await client.validate(KEY)).valid, true);
  assert.equal(calls[0].b.benefit_id, B);
  const other = clientWith(reply(200, { ...GRANT, benefit_id: ORG_ID }), { benefitId: B });
  assert.equal((await other.client.validate(KEY)).status, 'benefit_mismatch');
  const none = new lic.PolarLicenseClient({ organizationId: ORG_ID, machineFingerprint: 'machine-A', storage: { read: () => client.storage.read(), write() {}, clear() {} } });
  assert.equal(none.readCache(), null);
});

test('repair: the daily refresh deadline drives revalidation while Pro is active in memory', async () => {
  const polar = await startPolar(() => GRANTED());
  try {
    const vs = createVsCode({ files: [] });
    const ext = loadExtension(vs, { licenseSource: loadLicense(polar.base) });
    ext.activate(vs.context);
    vs.q.pick.push('Enter license key');
    vs.q.input.push(KEY);
    await vs.commands.get('sqlguard.activateLicense')();
    const before = polar.calls.length;
    await vs.commands.get('sqlguard.auditWorkspace')();
    assert.equal(polar.calls.length, before, 'fresh grant: no extra request');
    ext._setClock(() => Date.now() + 2 * DAY);
    await vs.commands.get('sqlguard.auditWorkspace')();
    assert.equal(polar.calls.length, before + 1, 'refresh due: revalidated although active');
  } finally {
    await polar.close();
  }
});
