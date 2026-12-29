import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { ROOT, read, require, tmpDir } from './helpers.mjs';

const real = require('../src/core/license.js');
const { RULES } = require('../src/core/auditor.js');
const pkg = JSON.parse(read('package.json'));
const VSIX = path.join(ROOT, 'dist', `${pkg.name}-${pkg.version}.vsix`);
const pack = () => {
  const r = spawnSync(process.execPath, ['scripts/pack-vsix.mjs'], { cwd: ROOT, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout;
};
const unzipP = (name) => spawnSync('unzip', ['-p', VSIX, name], { encoding: 'buffer', maxBuffer: 8 << 20 }).stdout;
const sha = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');

test('package: pack-vsix writes sqlguard-migrations-1.0.0.vsix, unzip -t reports no errors, and the archive is small', () => {
  assert.equal(path.basename(VSIX), 'sqlguard-migrations-1.0.0.vsix');
  assert.match(pack(), /Built VSIX: .*sqlguard-migrations-1\.0\.0\.vsix/);
  const t = spawnSync('unzip', ['-t', VSIX], { encoding: 'utf8' });
  assert.equal(t.status, 0, t.stdout);
  assert.match(t.stdout, /No errors detected/);
  assert.ok(fs.statSync(VSIX).size < 120 * 1024);
});

test('package: three consecutive packs are byte-identical (same SHA-256)', () => {
  const hashes = [];
  for (let i = 0; i < 3; i++) {
    pack();
    hashes.push(sha(VSIX));
  }
  assert.equal(new Set(hashes).size, 1, hashes.join(' '));
  assert.match(hashes[0], /^[0-9a-f]{64}$/);
});

test('package: the vsix has valid OPC parts, every source byte-for-byte, no tests or scripts, and a correct manifest', () => {
  pack();
  const list = spawnSync('unzip', ['-Z1', VSIX], { encoding: 'utf8' }).stdout.split('\n').filter(Boolean);
  for (const r of ['[Content_Types].xml', 'extension.vsixmanifest', 'extension/package.json', 'extension/src/extension.js', 'extension/icon.png', 'extension/README.md', 'extension/LICENSE.txt']) assert.ok(list.includes(r), r);
  const core = fs.readdirSync(path.join(ROOT, 'src/core')).filter((f) => f.endsWith('.js'));
  assert.deepEqual(core.sort(), ['auditor.js', 'license.js', 'pro-features.js', 'sql-parser.js']);
  for (const f of core) assert.ok(unzipP(`extension/src/core/${f}`).equals(fs.readFileSync(path.join(ROOT, 'src/core', f))), f);
  assert.ok(unzipP('extension/src/extension.js').equals(fs.readFileSync(path.join(ROOT, 'src/extension.js'))));
  assert.ok(unzipP('extension/LICENSE.txt').equals(fs.readFileSync(path.join(ROOT, 'LICENSE'))));
  assert.ok(!list.some((e) => /node_modules|test\/|scripts\/|dist\//.test(e)));
  const manifest = unzipP('extension.vsixmanifest').toString();
  assert.match(manifest, /<Identity Language="en-US" Id="sqlguard-migrations" Version="1\.0\.0" Publisher="loaitayem"/);
  assert.match(manifest, /Microsoft\.VisualStudio\.Code\.Engine" Value="\^1\.85\.0"/);
  const ct = unzipP('\\[Content_Types\\].xml').toString();
  for (const ext of ['.vsixmanifest', '.json', '.js', '.md', '.png', '.txt']) assert.ok(ct.includes(`Extension="${ext}"`), ext);
  assert.ok(unzipP('extension/package.json').equals(fs.readFileSync(path.join(ROOT, 'package.json'))));
});

test('package: icon.png is a valid 128x128 PNG that equals the deterministic generator output', () => {
  const png = fs.readFileSync(path.join(ROOT, 'icon.png'));
  assert.deepEqual([...png.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [128, 128]);
  assert.equal(png[25], 6, 'RGBA');
  assert.ok(png.length < 20 * 1024);
  const idat = png.subarray(png.indexOf('IDAT') + 4, png.indexOf('IEND') - 4);
  assert.equal(zlib.inflateSync(idat).length, 128 * (128 * 4 + 1));
  const tmp = path.join(tmpDir('sg-icon-'), 'icon.png');
  assert.equal(spawnSync(process.execPath, ['scripts/make-icon.mjs', tmp], { cwd: ROOT }).status, 0);
  assert.ok(fs.readFileSync(tmp).equals(png), 'generator output is byte-identical');
});

test('package: zero npm dependencies, no node_modules, our publisher id, Polar ids are placeholders or well formed', () => {
  assert.deepEqual([pkg.dependencies, pkg.devDependencies], [{}, {}]);
  assert.equal(fs.existsSync(path.join(ROOT, 'node_modules')), false);
  const found = spawnSync('find', [ROOT, '-name', 'node_modules'], { encoding: 'utf8' }).stdout.trim();
  assert.equal(found, '');
  assert.equal(pkg.publisher, 'loaitayem');
  const src = read('src/core/license.js');
  const org = /DEFAULT_ORGANIZATION_ID = '([^']+)'/.exec(src)[1];
  const url = /DEFAULT_CHECKOUT_URL = '([^']+)'/.exec(src)[1];
  assert.ok(org === 'POLAR_ORG_ID_PLACEHOLDER' || real.isValidUuid(org), org);
  assert.ok(/PLACEHOLDER/.test(url) || /^https:\/\/\S+$/.test(url), url);
  const setup = read('POLAR-SETUP.md');
  for (const needle of ['DEFAULT_ORGANIZATION_ID', 'DEFAULT_CHECKOUT_URL', 'POLAR_ORG_ID_PLACEHOLDER', 'POLAR_CHECKOUT_PLACEHOLDER', 'your-publisher-id', 'sqlguard-migrations-1.0.0.vsix', '$19']) assert.ok(setup.includes(needle), needle);
});

test('package: the folder stays under 280 KB of files', () => {
  pack();
  const size = (dir) => fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.name !== '.git')
    .reduce((n, e) => n + (e.isDirectory() ? size(path.join(dir, e.name)) : fs.statSync(path.join(dir, e.name)).size), 0);
  const kb = Math.ceil(size(ROOT) / 1024); // file sizes without .git; disk blocks differ from one file system to the next
  assert.ok(kb < 280, `${kb} KB`);
});

test('package: hygiene gate prints HYGIENE_CLEAN; only license.js imports http/https in src; shipped code never spawns processes', () => {
  const r = spawnSync(process.execPath, ['scripts/hygiene.mjs'], { cwd: ROOT, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout);
  assert.match(r.stdout, /^HYGIENE_CLEAN/);
  const spawnWord = ['child', 'process'].join('_');
  for (const f of ['src/extension.js', ...fs.readdirSync(path.join(ROOT, 'src/core')).map((x) => `src/core/${x}`), 'scripts/pack-vsix.mjs', 'scripts/make-icon.mjs']) {
    const text = read(f);
    assert.equal(text.includes(spawnWord), false, f);
    assert.equal(/require\(\s*['"](?:node:)?https?['"]/.test(text), f === 'src/core/license.js', f);
  }
});

test('package: package.json declares the five commands, the activation events and the SG-0xx ignore pattern', () => {
  assert.deepEqual(pkg.contributes.commands.map((c) => c.command), ['sqlguard.auditActive', 'sqlguard.auditWorkspace', 'sqlguard.exportReport', 'sqlguard.previewFixDiff', 'sqlguard.activateLicense']);
  assert.ok(pkg.activationEvents.includes('onLanguage:sql'));
  const pattern = new RegExp(pkg.contributes.configuration.properties['sqlguard.ignoreRules'].items.pattern);
  for (const r of RULES) assert.ok(pattern.test(r.id), r.id);
  assert.equal(pattern.test('SG-016'), false);
  assert.match(pkg.displayName, /SQLGuard/);
});

test.skip('at rest since December 29, 2026, no longer sold: docs: README documents every rule, the ignore syntax and the Pro and Free split; POLAR-SETUP and LICENSE exist', () => {
  const readme = read('docs/EARLIER-README.md');
  for (const r of RULES) {
    assert.ok(readme.includes(`| ${r.id} |`), r.id);
    assert.ok(r.help.length > 40 && r.title.length > 5);
  }
  for (const s of ['-- sqlguard-ignore SG-001', 'sqlguard-ignore-file', 'SARIF 2.1.0', 'formula-safe', '$19', 'ACCESS EXCLUSIVE', 'patch']) assert.ok(readme.includes(s), s);
  assert.match(read('LICENSE'), /^Free to use, not to resell/);
});
