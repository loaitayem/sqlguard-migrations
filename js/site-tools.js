// Pure helpers for the page (no DOM, no Node built-ins): audit one pasted migration and build every report from the result.
import { RULES, audit, scoreFiles, planFixes, toSarif, toCsv, toMarkdown } from './sqlguard-engine.js';

export const LIMITS = Object.freeze({ maxChars: 200000 });
export const RULE_IDS = Object.freeze(RULES.map((r) => r.id));
export const DEMO_SECRET = 'rotate-me-demo';

/** Keep only a short base name so a dropped file name cannot smuggle a path into a report. */
export function safeFileName(name) {
  const base = String(name || '').split(/[\\/]/).pop().replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 80);
  return base || 'migration.sql';
}

export function resolveDialect(requested) {
  return requested === 'sqlite' ? 'sqlite' : 'postgres';
}

/** Audit one file. Returns everything the page and the downloads need. */
export function analyze(text, { file = '', dialect = 'postgres' } = {}) {
  let source = String(text == null ? '' : text);
  const warnings = [];
  if (source.length > LIMITS.maxChars) {
    source = source.slice(0, LIMITS.maxChars);
    warnings.push(`Input was cut to the first ${LIMITS.maxChars} characters.`);
  }
  const resolved = resolveDialect(dialect);
  const name = safeFileName(file);
  const result = audit(source, { file: name, dialect: resolved });
  const fileResults = [{ file: name, result }];
  const health = scoreFiles(fileResults);
  const plan = planFixes(source, { file: name, dialect: resolved });
  return { dialect: result.dialect, file: name, source, result, fileResults, health, plan, warnings };
}

export function findingRows(a) {
  return a.result.findings.map((f) => ({
    ruleId: f.ruleId, severity: f.severity, category: f.category, line: f.line, lock: f.lock || '', message: f.message, help: f.help,
  }));
}

export function severityCounts(a) {
  return { error: a.result.counts.error, warning: a.result.counts.warning, info: a.result.counts.info };
}

export function filterRows(rows, { severity = 'all', text = '' } = {}) {
  const q = String(text).trim().toLowerCase();
  return rows.filter((r) => (severity === 'all' || r.severity === severity) && (!q || `${r.ruleId} ${r.category} ${r.message} ${r.help}`.toLowerCase().includes(q)));
}

export function plural(n, one, many) { return `${n} ${n === 1 ? one : many}`; }

export function verdictText(a) {
  const c = severityCounts(a);
  const total = c.error + c.warning + c.info;
  const kind = a.result.dialect === 'sqlite' ? 'SQLite migration' : 'Postgres migration';
  const lock = ` Highest lock level: ${a.result.highestLock}.`;
  if (!total) return `No findings in this ${kind}: safety score ${a.health.score}/100 (${a.health.grade}).${lock}`;
  return `${plural(total, 'finding', 'findings')} in this ${kind} (${c.error} error, ${c.warning} warning, ${c.info} info): safety score ${a.health.score}/100 (${a.health.grade}).${lock}`;
}

export function autoFixSummary(a) {
  if (a.plan.changed) return `${plural(a.plan.applied.length, 'safe fix', 'safe fixes')} planned. This is a preview only: nothing is edited, and review the diff before you apply it.`;
  if (a.plan.skipped.length || a.plan.notes.length) return 'No automatic fix is safe here; see the notes below.';
  return 'Nothing to fix automatically.';
}

export function reports(a) {
  return {
    sarif: `${JSON.stringify(toSarif(a.fileResults), null, 2)}\n`,
    csv: toCsv(a.fileResults),
    markdown: toMarkdown(a.fileResults),
  };
}

/** Findings and the three report formats must not repeat a secret literal that was only in the SQL. */
export function leaksSecret(a, secret) {
  const blob = JSON.stringify(findingRows(a)) + reports(a).sarif + reports(a).csv + reports(a).markdown;
  return blob.includes(secret);
}
