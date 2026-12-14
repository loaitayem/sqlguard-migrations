#!/usr/bin/env node
/**
 * Hygiene gate. Prints HYGIENE_CLEAN when:
 *  - no node_modules and no npm dependencies,
 *  - no internal project terms, absolute home paths, secrets or dynamic-code calls anywhere in the folder,
 *  - shipped code (src/, scripts/) never spawns processes, and only src/core/license.js touches http/https.
 * test/ may spawn `patch` and `unzip` and run a local fake license server; it is never packaged.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const T = ['col' + 'ony', 'tow' + 'er', 'ant wor' + 'ker', 'lo' + 'ai', 'one-sh' + 'ot'];
const EVERYWHERE = [
  [new RegExp(`\\b(${T.join('|')})\\b`, 'i'), 'internal term'],
  [new RegExp('/Us' + 'ers/'), 'absolute home path'],
  [new RegExp('\\bev' + 'al\\s*\\('), 'dynamic code'],
  [new RegExp('new\\s+Func' + 'tion\\b'), 'dynamic code'],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'private key'],
  [/\b(?:sk_live|ghp_|gho_|AKIA|xox[bp]-)[A-Za-z0-9_-]{10,}/, 'secret-like token'],
];
const SHIPPED = [
  [new RegExp('child' + '_process'), 'process spawning in shipped code'],
  [/(?:require\(\s*|from\s+)['"](?:node:)?https?['"]/, 'network module outside license.js'],
];
const problems = [];
let bytes = 0;
function walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.name === 'node_modules') problems.push(`node_modules present: ${p}`);
    if (e.isDirectory()) {
      if (e.name !== 'dist') walk(p);
      continue;
    }
    bytes += fs.statSync(p).size;
    if (!/\.(js|mjs|json|md|txt|yml)$/.test(e.name) && e.name !== 'LICENSE') continue;
    const rel = path.relative(ROOT, p).split(path.sep).join('/');
    const text = fs.readFileSync(p, 'utf8');
    if (rel !== 'scripts/hygiene.mjs') for (const [re, why] of EVERYWHERE) if (re.test(text)) problems.push(`${why} in ${rel}`);
    if (/^(src|scripts)\//.test(rel) && rel !== 'scripts/hygiene.mjs') {
      for (const [re, why] of SHIPPED) {
        if (rel === 'src/core/license.js' && why.startsWith('network')) continue;
        if (re.test(text)) problems.push(`${why} in ${rel}`);
      }
    }
    if (rel === 'package.json') {
      const pkg = JSON.parse(text);
      for (const k of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
        if (pkg[k] && Object.keys(pkg[k]).length) problems.push(`npm ${k} present`);
      }
    }
  }
}
walk(ROOT);
if (problems.length) {
  console.log(`HYGIENE_FAIL\n${problems.join('\n')}`);
  process.exit(1);
}
console.log(`HYGIENE_CLEAN (${(bytes / 1024).toFixed(1)} KB scanned, 0 node_modules, 0 npm dependencies)`);
