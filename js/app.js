// Page controller. User-controlled text (SQL, file names, findings, diffs) reaches the DOM through textContent only.
import { PRESETS, DEFAULT_PRESET } from './presets.js';
import { analyze, findingRows, filterRows, severityCounts, verdictText, autoFixSummary, reports } from './site-tools.js';

const $ = (id) => document.getElementById(id);
const state = { filter: 'all', text: '', run: 0, last: null, preset: null, file: '' };

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function fill(parent, children) { parent.replaceChildren(...children); }

function lockTone(level) {
  if (level === 'NONE') return 'ok';
  if (level === 'ACCESS EXCLUSIVE') return 'bad';
  return 'warn';
}

function renderFindings() {
  const all = findingRows(state.last);
  const rows = filterRows(all, { severity: state.filter, text: state.text });
  fill($('findings-body'), rows.map((f) => {
    const tr = el('tr');
    tr.dataset.rule = f.ruleId;
    tr.dataset.severity = f.severity;
    const detail = el('td', 'detail');
    detail.append(el('span', 'msg', f.message), el('span', 'help', f.help));
    tr.append(el('td', 'rule', f.ruleId), el('td', `sev ${f.severity}`, f.severity), el('td', 'line', String(f.line)), detail);
    return tr;
  }));
  const empty = $('findings-empty');
  empty.hidden = rows.length > 0;
  empty.textContent = all.length ? 'No findings match this filter.' : 'No findings.';
  document.querySelectorAll('[data-filter]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.filter === state.filter)));
}

function renderFix(a) {
  $('fix-summary').textContent = autoFixSummary(a);
  const diff = a.plan && a.plan.changed ? a.plan.diff : '';
  fill($('fix-diff'), diff ? diff.split('\n').filter((l, i, arr) => l !== '' || i < arr.length - 1).map((l) => {
    const kind = l.startsWith('+++') || l.startsWith('---') ? 'meta' : l.startsWith('@@') ? 'hunk' : l.startsWith('+') ? 'add' : l.startsWith('-') ? 'del' : 'ctx';
    return el('span', `dl ${kind}`, l);
  }) : [el('span', 'dl ctx', 'No diff: nothing can be fixed automatically.')]);
  const applied = a.plan ? a.plan.applied : [];
  const left = a.plan ? [...a.plan.skipped.map((s) => `${s.ruleId} line ${s.line}: ${s.reason}`), ...a.plan.notes] : [];
  fill($('fix-applied'), applied.length ? applied.map((x) => el('li', '', `${x.ruleId} line ${x.line}: ${x.description}`)) : [el('li', '', 'None.')]);
  fill($('fix-skipped'), left.length ? left.map((t) => el('li', '', t)) : [el('li', '', 'Nothing was held back.')]);
}

function render() {
  const a = state.last;
  const c = severityCounts(a);
  $('score').textContent = String(a.health.score);
  const badge = $('lock-badge');
  badge.textContent = a.result.highestLock;
  badge.className = `num lock ${lockTone(a.result.highestLock)}`;
  $('count-error').textContent = String(c.error);
  $('count-warning').textContent = String(c.warning);
  $('count-info').textContent = String(c.info);
  $('lock-note').textContent = a.result.dialect === 'sqlite'
    ? 'SQLite audit: Postgres-only rules are off. The badge is the Postgres lock these statements would take.'
    : 'The badge is the strongest Postgres lock this migration would request.';
  $('verdict').textContent = verdictText(a);
  renderFindings();
  renderFix(a);
}

function run() {
  const token = ++state.run;
  try {
    const dialect = $('dialect-select').value === 'sqlite' ? 'sqlite' : 'postgres';
    const a = analyze($('source-input').value, { file: state.file, dialect });
    state.last = a;
    const box = $('input-warnings');
    box.hidden = a.warnings.length === 0;
    fill(box, a.warnings.map((w) => el('li', '', w)));
    render();
    document.body.dataset.audit = String(token);
  } catch (err) {
    $('verdict').textContent = `Could not audit this input: ${err && err.message ? err.message : 'unknown error'}`;
  }
}

function loadPreset(id) {
  const p = PRESETS.find((x) => x.id === id) || PRESETS[0];
  state.preset = p.id;
  state.file = p.file;
  $('source-input').value = p.text;
  $('dialect-select').value = p.dialect;
  $('file-name').textContent = `Sample file name: ${p.file}`;
  $('preset-blurb').textContent = p.blurb;
  document.querySelectorAll('[data-preset]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.preset === p.id)));
  run();
}

function readFile(file) {
  const reader = new FileReader();
  reader.addEventListener('load', () => {
    state.file = file.name;
    state.preset = null;
    $('source-input').value = String(reader.result);
    $('file-name').textContent = `Local file: ${file.name} (read in this tab, not uploaded)`;
    document.querySelectorAll('[data-preset]').forEach((b) => b.setAttribute('aria-pressed', 'false'));
    $('preset-blurb').textContent = '';
    run();
  });
  reader.addEventListener('error', () => { $('file-name').textContent = 'That file could not be read.'; });
  reader.readAsText(file);
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = el('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  $('export-status').textContent = `Downloaded ${name} (${new TextEncoder().encode(text).length} bytes). Nothing was uploaded.`;
}

async function egressTest() {
  const out = $('egress-result');
  out.textContent = 'Trying...';
  try {
    await fetch(location.href, { cache: 'no-store' });
    out.textContent = 'The request was NOT blocked. Do not paste private data here.';
  } catch {
    out.textContent = 'Blocked by the browser: this page may not make any request, not even to its own server.';
  }
}

function init() {
  const row = $('preset-row');
  row.append(el('span', 'label', 'Samples:'));
  for (const p of PRESETS) {
    const b = el('button', 'chip', p.label);
    b.type = 'button';
    b.dataset.preset = p.id;
    b.addEventListener('click', () => loadPreset(p.id));
    row.append(b);
  }
  let timer = null;
  $('source-input').addEventListener('input', () => {
    // Edited text no longer belongs to the sample file name it started from.
    state.file = '';
    $('file-name').textContent = 'Pasted or edited text.';
    clearTimeout(timer);
    timer = setTimeout(run, 120);
  });
  $('dialect-select').addEventListener('change', run);
  $('file-pick').addEventListener('change', (e) => { const f = e.target.files && e.target.files[0]; if (f) readFile(f); });
  const box = $('source-input');
  box.addEventListener('dragover', (e) => e.preventDefault());
  box.addEventListener('drop', (e) => {
    const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (f) { e.preventDefault(); readFile(f); }
  });
  document.querySelectorAll('[data-filter]').forEach((b) => b.addEventListener('click', () => { state.filter = b.dataset.filter; if (state.last) renderFindings(); }));
  $('filter-text').addEventListener('input', (e) => { state.text = e.target.value; if (state.last) renderFindings(); });
  $('btn-sarif').addEventListener('click', () => state.last && download('sqlguard-report.sarif', reports(state.last).sarif, 'application/sarif+json'));
  $('btn-csv').addEventListener('click', () => state.last && download('sqlguard-report.csv', reports(state.last).csv, 'text/csv'));
  $('btn-md').addEventListener('click', () => state.last && download('sqlguard-report.md', reports(state.last).markdown, 'text/markdown'));
  $('btn-egress-test').addEventListener('click', egressTest);
  loadPreset(DEFAULT_PRESET);
}

init();
