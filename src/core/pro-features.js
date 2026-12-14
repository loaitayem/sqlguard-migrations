'use strict';

/**
 * SQLGuard Pro features (unlocked by a Polar.sh license, enforced by the extension layer):
 *   - Migration Safety Score 0-100 and the highest Postgres lock level a migration requests
 *   - safe dry-run auto-fix planner (unified diff only; never writes files)
 *   - SARIF 2.1.0, Markdown and RFC 4180 formula-safe CSV exporters
 */

const crypto = require('crypto');
const { RULES, LOCK_ORDER, audit, describe, timeoutEffect } = require('./auditor');

const PENALTY = Object.freeze({ error: 20, warning: 10, info: 3 });
const VERSION = '1.0.0';
const LOCK_TIMEOUT_LINE = "SET lock_timeout = '5s';";

function grade(score) {
  return score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
}

const maxLock = (levels) => levels.reduce((m, l) => (LOCK_ORDER.indexOf(l) > LOCK_ORDER.indexOf(m) ? l : m), 'NONE');

/** Migration Safety Score 0-100 per file and for the set (mean of file scores), plus the highest lock level seen. */
function scoreFiles(fileResults) {
  const files = fileResults.map(({ file, result }) => {
    let score = 100;
    for (const f of result.findings) score -= PENALTY[f.severity] || 0;
    score = Math.max(0, score);
    return { file, score, grade: grade(score), counts: result.counts, lock: result.highestLock || 'NONE' };
  });
  const score = files.length ? Math.round(files.reduce((a, f) => a + f.score, 0) / files.length) : 100;
  const totals = { error: 0, warning: 0, info: 0 };
  files.forEach((f) => Object.keys(totals).forEach((k) => (totals[k] += f.counts[k])));
  const worst = files.reduce((w, f) => (w === null || f.score < w.score ? f : w), null);
  return { score, grade: grade(score), files, totals, highestLock: maxLock(files.map((f) => f.lock)), worst: worst ? worst.file : null };
}

/** Per-file lock listing, highest first. */
function lockSummary(fileResults) {
  const files = fileResults.map(({ file, result }) => ({ file, level: result.highestLock || 'NONE', entries: (result.locks || []).filter((l) => l.level !== 'NONE') }));
  return { highest: maxLock(files.map((f) => f.level)), files: files.sort((a, b) => LOCK_ORDER.indexOf(b.level) - LOCK_ORDER.indexOf(a.level)) };
}

// ---------------------------------------------------------------- auto-fix planner

function lineIndexOf(starts, off) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= off) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

/** Is `off` strictly inside a token (a string, comment, quoted name or dollar body)? Inserting there would corrupt it. */
function insideToken(tokens, off) {
  let lo = 0;
  let hi = tokens.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const t = tokens[mid];
    if (off <= t.start) hi = mid - 1;
    else if (off >= t.end) lo = mid + 1;
    else return true;
  }
  return false;
}

function planFixes(text, opts = {}) {
  const file = opts.file || 'migration.sql';
  const source = String(text);
  const res = audit(source, opts);
  const { parsed } = res;
  const starts = parsed.starts;
  const applied = [];
  const skipped = [];
  const notes = [];
  const eofNl = source.endsWith('\n');
  const orig = source.split('\n');
  if (eofNl) orig.pop();
  const fileCr = source.includes('\r\n') ? '\r' : '';
  const ops = new Map();
  const op = (i) => {
    if (!ops.has(i)) ops.set(i, { before: [], inline: [], after: [], replace: null });
    return ops.get(i);
  };
  const skip = (f, reason) => skipped.push({ ruleId: f.ruleId, line: f.line, reason });
  const inline = (off, str) => {
    const li = lineIndexOf(starts, off);
    op(li).inline.push({ rel: off - starts[li], text: str });
  };
  const boundaryOk = (off) => !insideToken(parsed.tokens, off);

  if (res.syntaxErrors) {
    notes.push('Syntax errors (SG-000) are present, so no automatic fixes were planned.');
  } else if (res.dialect !== 'postgres') {
    notes.push('Automatic fixes are planned for the Postgres dialect only.');
  } else {
    let topDone = false;
    const noteByStmt = new Map(); // statement index -> { endLine, items: [] }
    const timeoutTouched = parsed.statements.some((s) => {
      const d = describe(s);
      return !!timeoutEffect(d, 'lock_timeout');
    });
    for (const f of res.findings) {
      if (f.ruleId === 'SG-001') {
        if (f.meta.op === 'drop') skip(f, 'DROP INDEX CONCURRENTLY needs its own migration outside a transaction; edit by hand');
        else if (f.meta.inTx) skip(f, 'inside a BEGIN ... COMMIT block, CONCURRENTLY is not allowed; move the index to its own migration');
        else if (f.meta.only) skip(f, 'CREATE INDEX ... ON ONLY (partitioned table) cannot be built CONCURRENTLY');
        else {
          inline(f.meta.insertAt, ' CONCURRENTLY');
          applied.push({ ruleId: 'SG-001', line: f.line, description: 'CREATE INDEX -> CREATE INDEX CONCURRENTLY' });
          notes.push('CONCURRENTLY cannot run inside a transaction: if your migration tool wraps each file in a transaction, put each concurrent index in its own non-transactional migration.');
        }
      } else if (f.ruleId === 'SG-003') {
        if (f.meta.inTx) {
          skip(f, 'inside a BEGIN ... COMMIT block, NOT VALID would move validation of existing rows out of the atomic migration; edit by hand');
          continue;
        }
        inline(f.meta.insertAt, ' NOT VALID');
        applied.push({ ruleId: 'SG-003', line: f.line, description: `Added NOT VALID to ADD ${f.meta.type === 'FOREIGN' ? 'FOREIGN KEY' : 'CHECK'} constraint` });
        const st = parsed.statements[f.stmtIndex];
        if (!noteByStmt.has(f.stmtIndex)) noteByStmt.set(f.stmtIndex, { endLine: st.endLine, endOff: st.end, items: [] });
        noteByStmt.get(f.stmtIndex).items.push({ table: f.meta.tsrc, constraint: f.meta.csrc });
      } else if (f.ruleId === 'SG-010') {
        const first = parsed.statements[0];
        if (timeoutTouched) skip(f, 'the file already changes lock_timeout somewhere; review it by hand');
        else if (!first) skip(f, 'no statement to place it before');
        else {
          const li = first.line - 1;
          if (!boundaryOk(starts[li])) skip(f, 'the first statement starts inside a multi-line comment');
          else if (!topDone) {
            op(li).before.push(LOCK_TIMEOUT_LINE + fileCr);
            topDone = true;
            applied.push({ ruleId: 'SG-010', line: f.line, description: `Inserted ${LOCK_TIMEOUT_LINE} before the first statement (line ${first.line})` });
          }
        }
      }
    }
    for (const n of noteByStmt.values()) {
      const nextStart = n.endLine < starts.length ? starts[n.endLine] : null;
      // exact identifier source text (quotes kept); a name with a line break cannot sit in a one-line comment
      const id = (src, what) => (!src ? `<${what}>` : /[\r\n]/.test(src) ? `<${what} containing a line break: copy it from the statement>` : src);
      const t = [...new Set(n.items.map((x) => `ALTER TABLE ${id(x.table, 'table name')} VALIDATE CONSTRAINT ${id(x.constraint, 'constraint name')};`))];
      if (nextStart !== null && !boundaryOk(nextStart)) {
        notes.push(`Run ${t.join(' ')} in a later step (no safe place to add a comment here).`);
        continue;
      }
      op(n.endLine - 1).after.push(`-- sqlguard: validate in a later step (SHARE UPDATE EXCLUSIVE, writes continue): ${t.join(' ')}${fileCr}`);
    }
    if (applied.some((a) => a.ruleId === 'SG-003')) notes.push('NOT VALID still enforces the constraint for new writes; run the VALIDATE CONSTRAINT note in a later step to check existing rows.');
  }

  // Apply inline insertions into each touched line (largest offset first so earlier offsets stay valid).
  const BOM = '﻿';
  for (const [i, o] of ops) {
    if (!o.inline.length) continue;
    const cr = orig[i].endsWith('\r') ? '\r' : '';
    let body = orig[i].replace(/\r$/, '');
    for (const ins of [...o.inline].sort((a, b) => b.rel - a.rel)) body = body.slice(0, ins.rel) + ins.text + body.slice(ins.rel);
    o.replace = [body + cr];
  }
  const o0 = ops.get(0);
  if (o0 && o0.before.length && orig[0] && orig[0].startsWith(BOM)) {
    o0.before[0] = BOM + o0.before[0];
    const base = o0.replace || [orig[0]];
    o0.replace = [base[0].slice(1), ...base.slice(1)];
  }

  // Expand every original line into its new lines (shared by the diff and the patched text).
  const last = orig.length - 1;
  const noEolLast = !eofNl && last >= 0;
  const expand = (i) => {
    const o = ops.get(i) || { before: [], replace: null, after: [] };
    const base = o.replace || [orig[i]];
    let news = [...o.before, ...base, ...o.after];
    if (noEolLast && i === last && (o.replace || o.after.length)) {
      news = news.map((l, k) => (k === news.length - 1 ? l.replace(/\r$/, '') : fileCr && !l.endsWith('\r') ? l + fileCr : l));
    }
    return { o, news };
  };

  const keyed = [...ops.keys()].sort((a, b) => a - b);
  const patched = [];
  for (let i = 0; i < orig.length; i++) patched.push(...expand(i).news);
  const patchedText = keyed.length ? patched.join('\n') + (eofNl ? '\n' : '') : source;

  const CTX = 3;
  const hunks = [];
  for (const i of keyed) {
    const lo = Math.max(0, i - CTX);
    const hi = Math.min(orig.length - 1, i + CTX);
    const prev = hunks[hunks.length - 1];
    if (prev && lo <= prev.hi + 1) prev.hi = Math.max(prev.hi, hi);
    else hunks.push({ lo, hi });
  }
  const NOEOL = '\\ No newline at end of file';
  const out = [];
  let delta = 0;
  for (const h of hunks) {
    const lines = [];
    let oldCount = 0;
    let newCount = 0;
    for (let i = h.lo; i <= h.hi; i++) {
      const { o, news } = expand(i);
      const atEnd = noEolLast && i === last;
      const changed = !!(o.replace || o.before.length || o.after.length);
      if (!changed) {
        lines.push(` ${orig[i]}`);
        oldCount++;
        newCount++;
        if (atEnd) lines.push(NOEOL);
        continue;
      }
      const origIdx = o.before.length;
      news.forEach((l, k) => {
        if (k === origIdx) {
          if (o.replace || (atEnd && o.after.length)) {
            lines.push(`-${orig[i]}`);
            oldCount++;
            if (atEnd) lines.push(NOEOL);
            lines.push(`+${l}`);
            newCount++;
          } else {
            lines.push(` ${l}`);
            oldCount++;
            newCount++;
          }
        } else {
          lines.push(`+${l}`);
          newCount++;
        }
      });
      if (atEnd && news.length) lines.push(NOEOL);
    }
    out.push(`@@ -${h.lo + 1},${oldCount} +${h.lo + 1 + delta},${newCount} @@`, ...lines);
    delta += newCount - oldCount;
  }
  const diff = hunks.length ? [`--- a/${file}`, `+++ b/${file}`, ...out].join('\n') + '\n' : '';
  return { file, diff, patchedText, applied, skipped, notes: [...new Set(notes)], changed: hunks.length > 0 };
}

// ---------------------------------------------------------------- exporters

const SARIF_LEVEL = Object.freeze({ error: 'error', warning: 'warning', info: 'note' });

function sarifUri(file) {
  return String(file).replace(/\\/g, '/').replace(/^\.\//, '').split('/').map((seg) => encodeURIComponent(seg)).join('/');
}

function toSarif(fileResults, opts = {}) {
  const rules = RULES.map((r) => ({
    id: r.id,
    name: r.id,
    shortDescription: { text: r.title },
    fullDescription: { text: r.help },
    help: { text: r.help },
    defaultConfiguration: { level: SARIF_LEVEL[r.severity] },
    properties: { category: r.category, tags: ['sql', 'migration', r.category.toLowerCase().replace(/\s+/g, '-')] },
  }));
  const results = [];
  for (const { file, result } of fileResults) {
    for (const f of result.findings) {
      const uri = sarifUri(file);
      results.push({
        ruleId: f.ruleId,
        ruleIndex: rules.findIndex((r) => r.id === f.ruleId),
        level: SARIF_LEVEL[f.severity] || 'warning',
        message: { text: f.message },
        locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: f.line, startColumn: f.col + 1, endLine: f.endLine, endColumn: f.endCol + 1 } } }],
        partialFingerprints: { 'sqlguardFingerprint/v1': crypto.createHash('sha256').update(`${uri}|${f.ruleId}|${f.message}`).digest('hex').slice(0, 32) },
        properties: { lock: f.lock || null },
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'SQLGuard', version: opts.version || VERSION, rules } }, columnKind: 'utf16CodeUnits', results }],
  };
}

const PLAIN_NUMBER = /^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/;
const LEADING_INVISIBLE = /^[\p{Cc}\p{Cf}\p{Z}﻿]/u;

/** Neutralize spreadsheet formula injection while leaving plain numbers untouched. */
function neutralizeFormula(value) {
  const s = String(value);
  if (s === '' || PLAIN_NUMBER.test(s)) return s;
  if (LEADING_INVISIBLE.test(s) || '=+-@\t\r\n'.includes(s[0])) return `'${s}`;
  return s;
}

function csvCell(value) {
  const s = neutralizeFormula(value == null ? '' : value);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function toCsv(fileResults) {
  const rows = [['file', 'line', 'column', 'rule', 'category', 'severity', 'lock', 'message', 'help']];
  for (const { file, result } of fileResults) {
    for (const f of result.findings) rows.push([file, f.line, f.col + 1, f.ruleId, f.category, f.severity, f.lock || '', f.message, f.help]);
  }
  return rows.map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

/** Escape untrusted text for Markdown: no HTML, links, images, tables or emphasis can be injected. */
function escapeMd(value) {
  return String(value == null ? '' : value)
    .replace(/\r\n|[\r\n\u2028\u2029]/g, ' ')
    .replace(/[\\`|<>[\]()*_&!~#]/g, (c) => `\\${c}`);
}

function toMarkdown(fileResults) {
  const health = scoreFiles(fileResults);
  const out = [];
  out.push('# SQLGuard report', '');
  out.push(`**Migration Safety Score:** ${health.score}/100 (${health.grade})  `);
  out.push(`**Highest lock level requested:** ${health.highestLock}  `);
  out.push(`**Findings:** ${health.totals.error} error, ${health.totals.warning} warning, ${health.totals.info} info across ${health.files.length} file(s)`, '');
  out.push('| File | Score | Lock | Errors | Warnings | Info |', '| --- | ---: | --- | ---: | ---: | ---: |');
  for (const f of health.files) out.push(`| ${escapeMd(f.file)} | ${f.score} | ${escapeMd(f.lock)} | ${f.counts.error} | ${f.counts.warning} | ${f.counts.info} |`);
  for (const { file, result } of fileResults) {
    if (!result.findings.length) continue;
    out.push('', `## ${escapeMd(file)}`, '', '| Line | Rule | Severity | Message |', '| ---: | --- | --- | --- |');
    for (const f of result.findings) out.push(`| ${f.line} | ${f.ruleId} | ${f.severity} | ${escapeMd(f.message)} |`);
  }
  return out.join('\n') + '\n';
}

module.exports = { PENALTY, LOCK_TIMEOUT_LINE, scoreFiles, lockSummary, planFixes, toSarif, toCsv, toMarkdown, neutralizeFormula, csvCell, escapeMd, sarifUri, insideToken };
