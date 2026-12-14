import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import Module, { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const require = createRequire(import.meta.url);
export const ORG_ID = '123e4567-e89b-12d3-a456-426614174000';
export const BENEFIT_ID = '223e4567-e89b-12d3-a456-426614174111';
export const KEY = 'SQLG-TEST-KEY-0001';
export const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
export function loadSource(rel, mutate = (s) => s, hooks = {}) {
  const file = path.join(ROOT, rel);
  const src = fs.readFileSync(file, 'utf8');
  const out = mutate(src);
  const m = new Module(file, null);
  m.filename = file;
  m.paths = Module._nodeModulePaths(path.dirname(file));
  const origLoad = Module._load;
  Module._load = function patched(request, parent, isMain) {
    if (parent === m && Object.prototype.hasOwnProperty.call(hooks, request)) return hooks[request];
    return origLoad.call(this, request, parent, isMain);
  };
  try { m._compile(out, file); } finally { Module._load = origLoad; }
  return m.exports;
}
export function swap(from, to) {
  return (s) => {
    if (!s.includes(from)) throw new Error(`mutation anchor not found: ${from}`);
    return s.replace(from, () => to);
  };
}
export const tmpDir = (p = 'sg-') => fs.mkdtempSync(path.join(os.tmpdir(), p));
export async function startPolar(handler) {
  const calls = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      let body = null;
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { /* not JSON */ }
      calls.push({ body });
      const out = handler(body, req);
      res.statusCode = out.status;
      for (const [k, v] of Object.entries(out.headers || {})) res.setHeader(k, v);
      if (!res.hasHeader('content-type') && typeof out.body === 'object') res.setHeader('content-type', 'application/json');
      res.end(typeof out.body === 'string' ? out.body : JSON.stringify(out.body));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return { base, calls, close: () => new Promise((r) => server.close(r)) };
}
export const GRANTED = (extra = {}) => ({ status: 200, body: Object.assign({ id: 'lic_1', organization_id: ORG_ID, benefit_id: BENEFIT_ID, status: 'granted', expires_at: null }, extra) });
export function loadLicense(apiBase) {
  return loadSource('src/core/license.js', (s) => {
    let out = s.replace("'POLAR_ORG_ID_PLACEHOLDER'", `'${ORG_ID}'`).replace("'POLAR_BENEFIT_ID_PLACEHOLDER'", `'${BENEFIT_ID}'`);
    if (apiBase) out = out.replace("'https://api.polar.sh'", `'${apiBase}'`);
    return out;
  });
}
export function createVsCode({ root, docs = [], config = {}, files = [] } = {}) {
  const q = { info: [], warn: [], error: [], input: [], pick: [], save: [] };
  const log = { info: [], warn: [], error: [], opened: [], external: [] };
  const commands = new Map();
  const listeners = { open: [], save: [], change: [], close: [] };
  const diagStore = new Map();
  const secretStore = new Map();
  const stateStore = new Map();
  const hoverProviders = [];
  const status = { text: '' };
  const subscriptions = [];
  class Range {
    constructor(a, b, c, d) { this.start = { line: a, character: b }; this.end = { line: c, character: d }; }
  }
  class Diagnostic { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } }
  class MarkdownString { constructor(v) { this.value = v || ''; } }
  class Hover { constructor(contents) { this.contents = contents; } }
  const take = (list) => list.shift();
  const vscode = {
    Range, Diagnostic, MarkdownString, Hover,
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    StatusBarAlignment: { Left: 1, Right: 2 },
    Uri: { file: (p) => ({ scheme: 'file', fsPath: p, toString: () => `file://${p}` }), parse: (s) => ({ scheme: s.split(':')[0], toString: () => s }) },
    env: { openExternal: async (u) => (log.external.push(u.toString()), true) },
    commands: {
      registerCommand: (id, fn) => (commands.set(id, fn), { dispose() {} }),
      executeCommand: async (id, ...a) => {
        if (!commands.has(id)) throw new Error(`command not found: ${id}`);
        return commands.get(id)(...a);
      },
    },
    languages: {
      createDiagnosticCollection: (name) => ({
        name,
        set: (uri, d) => diagStore.set(uri.fsPath, d),
        delete: (uri) => diagStore.delete(uri.fsPath),
        clear: () => diagStore.clear(),
        dispose() {},
      }),
      registerHoverProvider: (selector, provider) => (hoverProviders.push({ selector, provider }), { dispose() {} }),
    },
    window: {
      activeTextEditor: undefined,
      createStatusBarItem: () => ({
        set text(v) { status.text = v; },
        get text() { return status.text; },
        show() {},
        dispose() {},
      }),
      showInformationMessage: async (m) => (log.info.push(m), take(q.info)),
      showWarningMessage: async (m) => (log.warn.push(m), take(q.warn)),
      showErrorMessage: async (m) => (log.error.push(m), take(q.error)),
      showInputBox: async () => take(q.input),
      showQuickPick: async () => take(q.pick),
      showSaveDialog: async () => take(q.save),
      showTextDocument: async (d) => d,
    },
    workspace: {
      workspaceFolders: root ? [{ uri: { fsPath: root } }] : [],
      textDocuments: docs,
      getConfiguration: () => ({ get: (k, d) => (k in config ? config[k] : d) }),
      findFiles: async () => files.map((f) => ({ scheme: 'file', fsPath: f })),
      openTextDocument: async (o) => {
        const d = { languageId: o.language, getText: () => o.content, uri: { scheme: 'untitled', fsPath: 'Untitled-1' } };
        log.opened.push(d);
        return d;
      },
      onDidOpenTextDocument: (cb) => (listeners.open.push(cb), { dispose() {} }),
      onDidSaveTextDocument: (cb) => (listeners.save.push(cb), { dispose() {} }),
      onDidChangeTextDocument: (cb) => (listeners.change.push(cb), { dispose() {} }),
      onDidCloseTextDocument: (cb) => (listeners.close.push(cb), { dispose() {} }),
    },
  };
  const context = {
    subscriptions,
    secrets: {
      get: async (k) => secretStore.get(k),
      store: async (k, v) => void secretStore.set(k, v),
      delete: async (k) => void secretStore.delete(k),
    },
    globalState: {
      get: (k) => stateStore.get(k),
      update: async (k, v) => (v === undefined ? stateStore.delete(k) : stateStore.set(k, v)),
    },
  };
  return { vscode, context, q, log, commands, listeners, diagStore, secretStore, stateStore, hoverProviders, status };
}
export function makeDoc(fsPath, text, scheme = 'file', languageId = 'plaintext') {
  return { uri: { scheme, fsPath }, fileName: fsPath, languageId, getText: () => text };
}
export function loadExtension(vs, { mutateExtension, licenseSource } = {}) {
  const hooks = { vscode: vs.vscode };
  if (licenseSource) hooks['./core/license'] = licenseSource;
  return loadSource('src/extension.js', mutateExtension || ((s) => s), hooks);
}
export async function countNetworkCalls(fn) {
  const https = require('node:https');
  const httpMod = require('node:http');
  const net = require('node:net');
  const counts = { https: 0, http: 0, net: 0, fetch: 0 };
  const saved = { hr: https.request, hq: httpMod.request, nc: net.connect, f: globalThis.fetch };
  https.request = () => { counts.https++; throw new Error('network call in free mode'); };
  httpMod.request = () => { counts.http++; throw new Error('network call in free mode'); };
  net.connect = () => { counts.net++; throw new Error('network call in free mode'); };
  globalThis.fetch = () => { counts.fetch++; throw new Error('network call in free mode'); };
  try { await fn(); } finally { [https.request, httpMod.request, net.connect, globalThis.fetch] = [saved.hr, saved.hq, saved.nc, saved.f]; }
  return counts;
}
