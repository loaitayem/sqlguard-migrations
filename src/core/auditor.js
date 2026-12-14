'use strict';

/**
 * SQLGuard migration auditor: 16 deterministic rules (SG-000 .. SG-015) over the token stream from sql-parser.js.
 * Rules only ever look at real SQL tokens. Comments, string literals, quoted identifiers and dollar-quoted bodies
 * are separate token types, so a keyword inside them can never trigger a rule.
 */

const { parseSql, isWord, isPunct, identName, readQualified } = require('./sql-parser');

const LOCK_ORDER = Object.freeze(['NONE', 'SHARE UPDATE EXCLUSIVE', 'SHARE', 'SHARE ROW EXCLUSIVE', 'ACCESS EXCLUSIVE']);
const PG = ['postgres'];
const ALL = ['postgres', 'sqlite'];

const RULES = Object.freeze([
  { id: 'SG-000', severity: 'error', category: 'Syntax', dialects: ALL, title: 'Unterminated string, comment, dollar quote or unbalanced parentheses', help: 'Close the quote, comment or dollar-quoted body, or balance the parentheses. Until then the rest of the file cannot be read reliably and no automatic fix is planned.' },
  { id: 'SG-001', severity: 'warning', category: 'Locking', dialects: PG, title: 'CREATE INDEX / DROP INDEX without CONCURRENTLY', help: 'CREATE INDEX holds a SHARE lock (blocks all writes) for the whole build and DROP INDEX takes ACCESS EXCLUSIVE. Use CREATE INDEX CONCURRENTLY / DROP INDEX CONCURRENTLY, outside a transaction. Indexes on a table created in the same file are fine.', lock: 'SHARE / ACCESS EXCLUSIVE' },
  { id: 'SG-002', severity: 'error', category: 'Correctness', dialects: PG, title: 'CONCURRENTLY index statement inside BEGIN ... COMMIT', help: 'Postgres refuses CREATE INDEX CONCURRENTLY and DROP INDEX CONCURRENTLY inside a transaction block. Move it to its own migration that runs outside a transaction.' },
  { id: 'SG-003', severity: 'warning', category: 'Locking', dialects: PG, title: 'ADD CONSTRAINT (FOREIGN KEY / CHECK) without NOT VALID', help: 'Validating a new constraint scans the whole table while the lock is held. Add it NOT VALID, then run ALTER TABLE ... VALIDATE CONSTRAINT in a later step (it only takes SHARE UPDATE EXCLUSIVE).', lock: 'ACCESS EXCLUSIVE / SHARE ROW EXCLUSIVE during the scan' },
  { id: 'SG-004', severity: 'warning', category: 'Locking', dialects: PG, title: 'ALTER COLUMN ... TYPE', help: 'Changing a column type usually rewrites the table under an ACCESS EXCLUSIVE lock. Add a new column, backfill in batches and swap, unless the change is a binary-coercible widening (for example varchar(n) to a larger n or text).', lock: 'ACCESS EXCLUSIVE' },
  { id: 'SG-005', severity: 'error', category: 'Correctness', dialects: ALL, title: 'ADD COLUMN ... NOT NULL without DEFAULT', help: 'Fails on any table that already has rows. Add the column nullable (or with a constant DEFAULT), backfill, then enforce NOT NULL.' },
  { id: 'SG-006', severity: 'warning', category: 'Locking', dialects: PG, title: 'ADD COLUMN with a volatile DEFAULT', help: 'A volatile default (random(), gen_random_uuid(), clock_timestamp(), nextval(), serial types) is evaluated per row and forces a full table rewrite under ACCESS EXCLUSIVE, even on Postgres 11+. Add the column without a default and backfill in batches.', lock: 'ACCESS EXCLUSIVE (table rewrite)' },
  { id: 'SG-007', severity: 'warning', category: 'Locking', dialects: PG, title: 'SET NOT NULL without a validated CHECK (col IS NOT NULL) guard', help: 'SET NOT NULL scans the whole table under ACCESS EXCLUSIVE. First ADD CONSTRAINT ... CHECK (col IS NOT NULL) NOT VALID, VALIDATE CONSTRAINT, then SET NOT NULL (Postgres 12+ skips the scan), then drop the helper constraint.', lock: 'ACCESS EXCLUSIVE (table scan)' },
  { id: 'SG-008', severity: 'warning', category: 'Data loss', dialects: ALL, title: 'DROP TABLE / DROP COLUMN / TRUNCATE without explicit acknowledgement', help: 'Destructive and not reversible by a rollback of the application. Confirm a backup and that no running code still reads it, then acknowledge with the comment `-- sqlguard-ignore SG-008` on the same line or the line above. A bare sqlguard-ignore does not count.' },
  { id: 'SG-009', severity: 'error', category: 'Data loss', dialects: ALL, title: 'UPDATE or DELETE without a WHERE clause', help: 'Rewrites or removes every row in one statement, holding row locks until commit. Add a WHERE clause, or batch the work.' },
  { id: 'SG-010', severity: 'warning', category: 'Locking', dialects: PG, title: 'DDL without a prior SET lock_timeout', help: 'A DDL statement that waits for its lock blocks every query queued behind it, which is how a migration becomes an outage. Run SET lock_timeout = \'5s\'; first and retry on failure.' },
  { id: 'SG-011', severity: 'info', category: 'Locking', dialects: PG, title: 'Migration without SET statement_timeout', help: 'Bound how long a migration may run with SET statement_timeout = \'60s\'; (or per statement) so a surprise table scan cannot run for hours.' },
  { id: 'SG-012', severity: 'warning', category: 'Performance', dialects: ALL, title: 'CREATE TABLE foreign key column without a matching index', help: 'Deleting or updating a parent row scans the child table for referencing rows. Index the referencing column(s) (CREATE INDEX or a leading PRIMARY KEY / UNIQUE column).' },
  { id: 'SG-013', severity: 'info', category: 'Schema', dialects: PG, title: 'varchar(n) / char(n) / timestamp without time zone', help: 'In Postgres varchar(n) and char(n) add length-change migrations without a speed benefit (use text with a CHECK if needed), and timestamp without time zone silently drops time-zone meaning. Prefer text and timestamptz.' },
  { id: 'SG-014', severity: 'warning', category: 'Schema', dialects: ALL, title: 'SELECT * inside CREATE VIEW', help: 'A star hides which columns the view exposes. PostgreSQL expands it once at creation, so later column changes silently diverge or break the view; SQLite expands it each time the view is used, so its columns change silently. List the columns.' },
  { id: 'SG-015', severity: 'error', category: 'Secrets', dialects: ALL, title: 'Hardcoded secret or password in migration SQL', help: 'Migrations are committed and replayed everywhere. Set passwords and tokens through your secret manager or a runtime variable, never as a literal in SQL. Rotate anything already committed.' },
]);

const RULE_BY_ID = Object.freeze(Object.fromEntries(RULES.map((r) => [r.id, r])));

const VOLATILE_FUNCS = new Set(['random', 'gen_random_uuid', 'uuid_generate_v1', 'uuid_generate_v1mc', 'uuid_generate_v4', 'uuidv4', 'uuidv7', 'clock_timestamp', 'timeofday', 'nextval', 'setseed', 'txid_current', 'pg_backend_pid']);
const SERIAL_TYPES = new Set(['SERIAL', 'BIGSERIAL', 'SMALLSERIAL', 'SERIAL2', 'SERIAL4', 'SERIAL8']);
const COLUMN_STOP = new Set(['NOT', 'NULL', 'CHECK', 'REFERENCES', 'CONSTRAINT', 'PRIMARY', 'UNIQUE', 'COLLATE', 'GENERATED', 'DEFERRABLE', 'INITIALLY']);
const TABLE_CONSTRAINT_START = new Set(['CONSTRAINT', 'CHECK', 'FOREIGN', 'PRIMARY', 'UNIQUE', 'EXCLUDE']);
const DML = new Set(['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'MERGE']);
const SECRET_LITERAL = /^(?:sk_(?:live|test)_|rk_live_|pk_live_|ghp_|gho_|ghs_|github_pat_|glpat-|xox[abprs]-|AKIA[0-9A-Z]{12,}|ASIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;
const PLACEHOLDER_LITERAL = /^(?:\$\{[^}]*\}|\{\{[^}]*\}\}|<[^>]*>|%\([^)]*\)s|%s|\?|\$\d+|:\w+)$/;

const short = (s, n = 60) => {
  const one = String(s).replace(/\s+/g, ' ');
  return one.length > n ? `${one.slice(0, n - 1)}…` : one;
};
// Schema-aware relation identity: the last two name parts, an unqualified name meaning public.
const relKey = (parts) => (parts.length ? (parts.length === 1 ? ['public', parts[0]] : parts.slice(-2)).join('\u0001') : '');
const HOLD_COST = ['new table', 'brief', 'table scan, writes continue', 'index build', 'table scan', 'table rewrite'];
const isName = (x) => !!x && (x.type === 'word' || x.type === 'qident');

/** Strip parentheses that wrap the whole token list. */
function stripParens(toks) {
  while (toks.length > 1 && isPunct(toks[0], '(') && isPunct(toks[toks.length - 1], ')') && toks.every((x, i) => i === 0 || i === toks.length - 1 || x.depth > toks[0].depth)) toks = toks.slice(1, -1);
  return toks;
}

/** Columns a boolean predicate proves non-null (top-level AND of `col IS NOT NULL`); pure = nothing else is in it. */
function nullGuards(toks) {
  toks = stripParens(toks);
  const cols = new Set();
  const base = toks.length ? toks[0].depth : 0;
  if (toks.some((x) => x.depth === base && W(x) === 'OR')) return { cols, pure: false };
  let pure = toks.length > 0;
  let cur = [];
  const end = () => {
    const c = stripParens(cur);
    if (c.length === 4 && isName(c[0]) && W(c[1]) === 'IS' && W(c[2]) === 'NOT' && W(c[3]) === 'NULL') cols.add(identName(c[0]));
    else pure = false;
    cur = [];
  };
  for (const x of toks) {
    if (x.depth === base && W(x) === 'AND') end();
    else cur.push(x);
  }
  end();
  return { cols, pure };
}

/** Transaction-aware session state: timeouts (session value + SET LOCAL override), tables created here, validated checks. */
const newState = () => ({ lock: { s: false, l: null }, stmt: { s: false, l: null }, created: new Set(), checks: new Map() });
const snap = (x) => ({ lock: { ...x.lock }, stmt: { ...x.stmt }, created: new Set(x.created), checks: new Map([...x.checks].map(([k, v]) => [k, v.map((c) => ({ ...c }))])) });
const effective = (g) => (g.l !== null ? g.l : g.s);

// ---------------------------------------------------------------- statement description

function splitTop(tokens, baseDepth) {
  const parts = [];
  let cur = [];
  for (const t of tokens) {
    if (t.type === 'punct' && t.text === ',' && t.depth === baseDepth) {
      parts.push(cur);
      cur = [];
    } else cur.push(t);
  }
  parts.push(cur);
  return parts.filter((p) => p.length);
}

const W = (t) => (t && t.type === 'word' ? t.upper : '');
const seq = (toks, i, ...words) => words.every((x, k) => W(toks[i + k]) === x);

function classifyAction(a) {
  const w = a.map(W);
  const base = { toks: a, w, kind: 'other', first: a[0], last: a[a.length - 1] };
  if (w[0] === 'ADD') {
    let j = 1;
    const hasColumnKw = w[j] === 'COLUMN';
    if (hasColumnKw) j++;
    if (!hasColumnKw && TABLE_CONSTRAINT_START.has(w[j])) {
      let k = j;
      let cname = null;
      if (w[k] === 'CONSTRAINT') {
        cname = identName(a[k + 1]);
        k += 2;
      }
      const ctype = w[k] || '';
      const notValid = a.some((t, idx) => W(t) === 'NOT' && W(a[idx + 1]) === 'VALID');
      return Object.assign(base, { kind: 'add-constraint', ctype, cname, ci: k, notValid, usingIndex: seq(a, 0, 'ADD') && a.some((t, idx) => W(t) === 'USING' && W(a[idx + 1]) === 'INDEX') });
    }
    if (seq(a, j, 'IF', 'NOT', 'EXISTS')) j += 3;
    const nameTok = a[j];
    return Object.assign(base, { kind: 'add-column', nameTok, name: identName(nameTok), typeIdx: j + 1 });
  }
  if (w[0] === 'ALTER') {
    let j = 1;
    if (w[j] === 'CONSTRAINT') return base;
    if (w[j] === 'COLUMN') j++;
    const nameTok = a[j];
    const rest = j + 1;
    if (w[rest] === 'TYPE') return Object.assign(base, { kind: 'alter-type', nameTok, name: identName(nameTok), typeIdx: rest + 1 });
    if (seq(a, rest, 'SET', 'DATA', 'TYPE')) return Object.assign(base, { kind: 'alter-type', nameTok, name: identName(nameTok), typeIdx: rest + 3 });
    if (seq(a, rest, 'SET', 'NOT', 'NULL')) return Object.assign(base, { kind: 'set-not-null', nameTok, name: identName(nameTok) });
    return base;
  }
  if (w[0] === 'DROP' && w[1] === 'CONSTRAINT') return Object.assign(base, { kind: 'drop-constraint', cname: identName(a[seq(a, 2, 'IF', 'EXISTS') ? 4 : 2]) });
  if (w[0] === 'DROP') return Object.assign(base, { kind: 'drop-column' });
  if (w[0] === 'VALIDATE' && w[1] === 'CONSTRAINT') return Object.assign(base, { kind: 'validate', cname: identName(a[2]) });
  if (w[0] === 'RENAME' && w[1] === 'TO') return Object.assign(base, { kind: 'rename-table', to: identName(a[2]) });
  return base;
}

/** `[ONLY] name [*] [, ...]` table lists of DROP TABLE and TRUNCATE; every target is kept. */
function tableList(t, j) {
  const out = [];
  for (;;) {
    if (W(t[j]) === 'ONLY') j++;
    const q = readQualified(t, j);
    if (!q.parts.length) break;
    out.push({ name: q.name, key: relKey(q.parts) });
    j = isPunct(t[q.next], '*') ? q.next + 1 : q.next;
    if (!isPunct(t[j], ',')) break;
    j++;
  }
  return out;
}

function describe(stmt) {
  const t = stmt.tokens;
  const w = t.map(W);
  const d = { stmt, t, w, kind: 'other' };
  if (!t.length) return d;
  if (w[0] === 'BEGIN' || (w[0] === 'START' && w[1] === 'TRANSACTION')) {
    if (w[0] === 'BEGIN' && (w[1] === 'ATOMIC')) return d;
    return Object.assign(d, { kind: 'tx-begin' });
  }
  if (w[0] === 'SAVEPOINT') return Object.assign(d, { kind: 'savepoint', name: identName(t[1]) });
  if (w[0] === 'RELEASE') return Object.assign(d, { kind: 'release', name: identName(t[w[1] === 'SAVEPOINT' ? 2 : 1]) });
  if (w[0] === 'COMMIT' || w[0] === 'END' || w[0] === 'ROLLBACK' || w[0] === 'ABORT') {
    if (w[1] === 'PREPARED') return d;
    let j = w[1] === 'WORK' || w[1] === 'TRANSACTION' ? 2 : 1;
    if (w[0] === 'ROLLBACK' && w[j] === 'TO') {
      if (w[j + 1] === 'SAVEPOINT') j++;
      return Object.assign(d, { kind: 'rollback-to', name: identName(t[j + 1]) });
    }
    // COMMIT / ROLLBACK ... AND [NO] CHAIN: AND CHAIN ends this transaction and immediately starts the next one
    return Object.assign(d, { kind: 'tx-end', commit: w[0] === 'COMMIT' || w[0] === 'END', chain: w[j] === 'AND' && w[j + 1] === 'CHAIN' });
  }
  if (w[0] === 'SET' || w[0] === 'RESET') return Object.assign(d, { kind: w[0].toLowerCase() });
  if (w[0] === 'TRUNCATE') {
    let j = 1;
    if (w[j] === 'TABLE') j++;
    return Object.assign(d, { kind: 'truncate', targets: tableList(t, j) });
  }
  if (w[0] === 'UPDATE' || w[0] === 'DELETE') return Object.assign(d, { kind: w[0].toLowerCase(), dml: [{ at: 0, end: t.length }] });
  if (w[0] === 'WITH') {
    // every data-modifying clause: each CTE body `AS ( UPDATE|DELETE ... )` and the outer command
    const dml = [];
    t.forEach((x, i) => {
      if ((W(x) === 'UPDATE' || W(x) === 'DELETE') && isPunct(t[i - 1], '(') && ['AS', 'MATERIALIZED'].includes(W(t[i - 2]))) {
        let e = i;
        while (e < t.length && t[e].depth >= x.depth) e++;
        dml.push({ at: i, end: e });
      }
    });
    const hit = t.findIndex((x, i) => i > 0 && x.depth === 0 && x.type === 'word' && DML.has(x.upper));
    if (hit > 0 && (t[hit].upper === 'UPDATE' || t[hit].upper === 'DELETE')) dml.push({ at: hit, end: t.length });
    return Object.assign(d, { dml }, dml.length ? { kind: 'with-dml' } : {});
  }
  if (w[0] === 'DROP') {
    if (w[1] === 'INDEX') {
      let j = 2;
      const concurrently = w[j] === 'CONCURRENTLY';
      if (concurrently) j++;
      return Object.assign(d, { kind: 'drop-index', concurrently, indexTok: t[1], concurrentlyTok: concurrently ? t[2] : null });
    }
    if (w[1] === 'TABLE') {
      let j = 2;
      if (seq(t, j, 'IF', 'EXISTS')) j += 2;
      return Object.assign(d, { kind: 'drop-table', targets: tableList(t, j) });
    }
    return Object.assign(d, { kind: 'drop-other' });
  }
  if (w[0] === 'ALTER' && w[1] === 'TABLE') {
    let j = 2;
    if (seq(t, j, 'IF', 'EXISTS')) j += 2;
    if (w[j] === 'ONLY') j++;
    const q = readQualified(t, j);
    const rest = t.slice(isPunct(t[q.next], '*') ? q.next + 1 : q.next); // optional descendant marker
    const actions = splitTop(rest, 0).map(classifyAction);
    return Object.assign(d, { kind: 'alter-table', table: q.name, tkey: relKey(q.parts), tsrc: q.src, actions });
  }
  if (w[0] === 'CREATE') {
    let j = 1;
    if (w[j] === 'OR' && w[j + 1] === 'REPLACE') j += 2;
    if (w[j] === 'UNIQUE') j++;
    if (w[j] === 'INDEX') {
      const indexTok = t[j];
      j++;
      const concurrently = w[j] === 'CONCURRENTLY';
      const concurrentlyTok = concurrently ? t[j] : null;
      if (concurrently) j++;
      const onAt = t.findIndex((x, i) => i >= j && x.depth === 0 && W(x) === 'ON');
      let k = onAt + 1;
      let only = false;
      if (onAt >= 0 && W(t[k]) === 'ONLY') {
        only = true;
        k++;
      }
      const q = onAt >= 0 ? readQualified(t, k) : { name: '', next: t.length };
      const open = t.findIndex((x, i) => i >= q.next && isPunct(x, '(') && x.depth === 0);
      let cols = [];
      let pred = null;
      if (open >= 0) {
        let close = open + 1;
        while (close < t.length && !(isPunct(t[close], ')') && t[close].depth === 0)) close++;
        const wh = t.findIndex((x, i) => i > close && x.depth === 0 && W(x) === 'WHERE');
        if (wh >= 0) pred = t.slice(wh + 1);
        cols = splitTop(t.slice(open + 1, close), 1).map((e) => (e[0] && (e[0].type === 'word' || e[0].type === 'qident') && (e.length === 1 || e[1].type === 'word') ? identName(e[0]) : null));
      }
      return Object.assign(d, { kind: 'create-index', indexTok, concurrently, concurrentlyTok, table: q.name, tkey: relKey(q.parts), only, cols, pred });
    }
    // CREATE [OR REPLACE] [TEMP|MATERIALIZED|RECURSIVE ...] VIEW
    const viewAt = t.findIndex((x, i) => i < 8 && W(x) === 'VIEW');
    if (viewAt > 0 && !t.slice(0, viewAt).some((x) => ['TABLE', 'INDEX', 'FUNCTION'].includes(W(x)))) return Object.assign(d, { kind: 'create-view' });
    const tableAt = t.findIndex((x, i) => i < 7 && W(x) === 'TABLE');
    if (tableAt > 0 && t.slice(1, tableAt).every((x) => ['GLOBAL', 'LOCAL', 'TEMP', 'TEMPORARY', 'UNLOGGED'].includes(W(x)))) {
      let k = tableAt + 1;
      const ifNot = seq(t, k, 'IF', 'NOT', 'EXISTS');
      if (ifNot) k += 3;
      const q = readQualified(t, k);
      const open = isPunct(t[q.next], '(') ? q.next : -1;
      let elements = [];
      if (open >= 0) {
        const d0 = t[open].depth;
        let close = open + 1;
        while (close < t.length && !(isPunct(t[close], ')') && t[close].depth === d0)) close++;
        elements = splitTop(t.slice(open + 1, close), d0 + 1);
      }
      return Object.assign(d, { kind: 'create-table', table: q.name, tkey: relKey(q.parts), ifNot, elements, temp: t.slice(1, tableAt).some((x) => W(x) === 'TEMP' || W(x) === 'TEMPORARY') });
    }
  }
  return d;
}

/** For SET / RESET / set_config statements: which timeout is touched and what happens to it. */
function timeoutEffect(d, name) {
  const t = d.t;
  const lname = name.toLowerCase();
  if (d.kind === 'reset') {
    if (W(t[1]) === 'ALL' || (t[1] && identName(t[1]) === lname)) return { op: 'clear' };
    return null;
  }
  if (d.kind === 'set') {
    let j = 1;
    let local = false;
    if (W(t[j]) === 'SESSION' || W(t[j]) === 'LOCAL') {
      local = W(t[j]) === 'LOCAL';
      j++;
    }
    if (!t[j] || identName(t[j]) !== lname) return null;
    const val = t[j + 2];
    const eq = isPunct(t[j + 1], '=') || W(t[j + 1]) === 'TO';
    if (!eq || !val) return null;
    const text = val.type === 'string' ? val.value : val.text;
    const zero = /^0+(?:\.0+)?\s*(?:ms|s|min|h|d)?$/i.test(String(text).trim()) || W(val) === 'DEFAULT';
    return { op: zero ? 'clear' : 'set', local };
  }
  if (d.kind === 'other' || d.w[0] === 'SELECT') {
    const i = t.findIndex((x, k) => W(x) === 'SET_CONFIG' && isPunct(t[k + 1], '('));
    if (i >= 0 && t[i + 2] && t[i + 2].type === 'string' && t[i + 2].value.toLowerCase() === lname) {
      const v = t[i + 4];
      const text = v && v.type === 'string' ? v.value : '';
      const zero = /^0+(?:\.0+)?\s*(?:ms|s|min|h|d)?$/i.test(text.trim());
      const localArg = t[i + 6] && W(t[i + 6]) === 'TRUE';
      return { op: zero || !text ? 'clear' : 'set', local: !!localArg };
    }
  }
  return null;
}

// ---------------------------------------------------------------- audit

function audit(input, opts = {}) {
  const dialect = opts.dialect === 'sqlite' ? 'sqlite' : 'postgres';
  const parsed = parseSql(input, dialect);
  const { statements } = parsed;
  const ignoreSet = new Set((opts.ignoreRules || []).map((r) => String(r).toUpperCase()));
  const raw = [];
  const locks = [];

  const addAt = (ruleId, a, b, message, extra = {}) => {
    const rule = RULE_BY_ID[ruleId];
    const end = b || a;
    raw.push(
      Object.assign(
        {
          ruleId,
          severity: rule.severity,
          category: rule.category,
          title: rule.title,
          message,
          help: rule.help,
          line: a.line,
          col: a.col,
          endLine: end.endLine,
          endCol: end.endCol,
          fixable: false,
          meta: {},
        },
        extra
      )
    );
  };

  // ---- SG-000: tokenizer errors and unbalanced parentheses (CREATE RULE action lists included)
  for (const e of parsed.errors) {
    raw.push({ ruleId: 'SG-000', severity: 'error', category: 'Syntax', title: RULE_BY_ID['SG-000'].title, message: e.message, help: RULE_BY_ID['SG-000'].help, line: e.line, col: e.col, endLine: e.endLine, endCol: e.endCol, fixable: false, meta: {}, stmtIndex: -1 });
  }
  const descs = statements.map(describe);
  for (const d of descs) {
    let depth = 0;
    let bad = null;
    for (const x of d.t) {
      if (isPunct(x, '(')) depth++;
      else if (isPunct(x, ')')) {
        depth--;
        if (depth < 0) {
          bad = { tok: x, msg: 'Unmatched closing parenthesis' };
          break;
        }
      }
    }
    if (!bad && depth > 0) {
      const open = [];
      for (const x of d.t) {
        if (isPunct(x, '(')) open.push(x);
        else if (isPunct(x, ')')) open.pop();
      }
      bad = { tok: open[open.length - 1], msg: 'Unclosed parenthesis' };
    }
    if (bad && !parsed.errors.length) addAt('SG-000', bad.tok, bad.tok, `${bad.msg} in this statement`, { stmtIndex: d.stmt.index });
  }
  // Structural validity is independent of whether SG-000 is shown or ignored: rewrites need a fully readable file.
  const syntaxErrors = raw.filter((f) => f.ruleId === 'SG-000').length;

  // ---- precompute file-level facts
  const indexes = []; // { key, cols, pred }
  for (const d of descs) if (d.kind === 'create-index') indexes.push({ key: d.tkey, cols: d.cols, pred: d.pred });

  // ---- statement walk (transaction- and savepoint-aware state)
  let st = newState();
  let inTx = false;
  let txBase = null;
  let sps = [];
  let firstLockDdl = null;
  let firstTimeoutStmt = null;
  const isNew = (key) => !!key && st.created.has(key);
  const beginTx = () => {
    inTx = true;
    txBase = snap(st);
    sps = [];
  };
  const applyGuc = (g, e) => {
    if (!e) return;
    if (!e.local) {
      g.s = e.op === 'set';
      g.l = null;
    } else if (inTx) g.l = e.op === 'set'; // SET LOCAL outside a transaction has no effect
  };

  const lockPush = (d, level, hold, what) => locks.push({ level, hold, line: d.stmt.line, endLine: d.stmt.endLine, statement: short(what, 80), stmtIndex: d.stmt.index });

  for (const d of descs) {
    const si = d.stmt.index;
    const t = d.t;
    applyGuc(st.lock, timeoutEffect(d, 'lock_timeout'));
    applyGuc(st.stmt, timeoutEffect(d, 'statement_timeout'));
    if (d.kind === 'tx-begin') {
      beginTx();
      continue;
    }
    if (d.kind === 'savepoint') {
      if (inTx) sps.push({ name: d.name, s: snap(st) });
      continue;
    }
    if (d.kind === 'release' || d.kind === 'rollback-to') {
      const k = sps.map((x) => x.name).lastIndexOf(d.name);
      if (k >= 0 && d.kind === 'release') sps.length = k;
      else if (k >= 0) {
        st = snap(sps[k].s);
        sps.length = k + 1;
      }
      continue;
    }
    if (d.kind === 'tx-end') {
      if (!d.commit && txBase) st = snap(txBase);
      st.lock.l = null;
      st.stmt.l = null;
      inTx = false;
      txBase = null;
      sps = [];
      if (d.chain) beginTx(); // AND CHAIN: the next statement is inside a new transaction
      continue;
    }

    // ----- qualifying statements for SG-010 / SG-011
    const keys = d.kind === 'alter-table' || d.kind === 'create-index' ? [d.tkey] : d.targets ? d.targets.map((x) => x.key) : null;
    const old = keys ? keys.filter((k) => !isNew(k)) : [];
    const onNewTable = !!keys && !old.length;
    const lockDdl = !onNewTable && ['alter-table', 'create-index', 'drop-index', 'drop-table', 'truncate', 'drop-other'].includes(d.kind);
    const heavy = lockDdl || (!!d.dml && d.dml.length > 0);

    if (lockDdl && !effective(st.lock) && !firstLockDdl) firstLockDdl = d;
    if (heavy && !effective(st.stmt) && !firstTimeoutStmt) firstTimeoutStmt = d;

    // ----- CREATE INDEX / DROP INDEX
    if (d.kind === 'create-index') {
      const newTbl = onNewTable;
      lockPush(d, newTbl ? 'NONE' : d.concurrently ? 'SHARE UPDATE EXCLUSIVE' : 'SHARE', newTbl ? 'new table' : 'index build', `CREATE INDEX ON ${d.table}`);
      if (d.concurrently && inTx) {
        addAt('SG-002', t[0], d.concurrentlyTok, `CREATE INDEX CONCURRENTLY on ${short(d.table)} inside a BEGIN ... COMMIT block fails with "cannot run inside a transaction block"`, { stmtIndex: si, meta: { stmt: 'CREATE INDEX' } });
      }
      if (!d.concurrently && !newTbl) {
        const fixable = !inTx && !d.only;
        addAt('SG-001', t[0], d.indexTok, `CREATE INDEX on ${short(d.table)} without CONCURRENTLY blocks all writes (SHARE lock) while the index builds${inTx ? ' (inside a transaction, so CONCURRENTLY is not possible here)' : ''}`, { stmtIndex: si, fixable, lock: 'SHARE', meta: { op: 'create', inTx, only: d.only, insertAt: d.indexTok.end, table: d.table } });
      }
    } else if (d.kind === 'drop-index') {
      lockPush(d, d.concurrently ? 'SHARE UPDATE EXCLUSIVE' : 'ACCESS EXCLUSIVE', d.concurrently ? 'brief' : 'brief, but queues all traffic behind it', 'DROP INDEX');
      if (d.concurrently && inTx) addAt('SG-002', t[0], d.concurrentlyTok, 'DROP INDEX CONCURRENTLY inside a BEGIN ... COMMIT block fails with "cannot run inside a transaction block"', { stmtIndex: si, meta: { stmt: 'DROP INDEX' } });
      if (!d.concurrently) addAt('SG-001', t[0], d.indexTok, 'DROP INDEX without CONCURRENTLY takes an ACCESS EXCLUSIVE lock on the table', { stmtIndex: si, fixable: false, lock: 'ACCESS EXCLUSIVE', meta: { op: 'drop', inTx } });
    }

    // ----- ALTER TABLE
    if (d.kind === 'alter-table') {
      let level = 'NONE';
      let hold = 'new table';
      const raise = (lv, h) => {
        const c = LOCK_ORDER.indexOf(lv) - LOCK_ORDER.indexOf(level);
        if (c > 0 || (c === 0 && HOLD_COST.indexOf(h) > HOLD_COST.indexOf(hold))) {
          level = lv;
          hold = h;
        }
      };
      const checks = st.checks.get(d.tkey) || [];
      for (const a of d.actions) {
        const spanA = a.first;
        if (a.kind === 'add-constraint') {
          const fk = a.ctype === 'FOREIGN';
          const chk = a.ctype === 'CHECK';
          if (!onNewTable) {
            if (fk) raise('SHARE ROW EXCLUSIVE', a.notValid ? 'brief' : 'table scan');
            else if (a.ctype === 'PRIMARY' || a.ctype === 'UNIQUE' || a.ctype === 'EXCLUDE') raise('ACCESS EXCLUSIVE', a.usingIndex ? 'brief' : 'index build');
            else raise('ACCESS EXCLUSIVE', a.notValid ? 'brief' : 'table scan');
          }
          if (chk && isPunct(a.toks[a.ci + 1], '(')) {
            const ob = a.ci + 1;
            let e = ob + 1;
            while (e < a.toks.length && !(isPunct(a.toks[e], ')') && a.toks[e].depth === a.toks[ob].depth)) e++;
            const g = nullGuards(a.toks.slice(ob + 1, e));
            if (g.cols.size) {
              checks.push({ name: a.cname, cols: g.cols, valid: !a.notValid });
              st.checks.set(d.tkey, checks);
            }
          }
          if ((fk || chk) && !a.notValid && !onNewTable && !a.usingIndex) {
            addAt('SG-003', spanA, a.toks[Math.min(a.toks.length - 1, a.cname ? 3 : 1)], `ADD ${fk ? 'FOREIGN KEY' : 'CHECK'} constraint${a.cname ? ` ${short(a.cname)}` : ''} on ${short(d.table)} without NOT VALID scans the whole table while holding the lock`, { stmtIndex: si, fixable: true, lock: fk ? 'SHARE ROW EXCLUSIVE' : 'ACCESS EXCLUSIVE', meta: { insertAt: a.toks[a.toks.length - 1].end, table: d.table, tsrc: d.tsrc, constraint: a.cname || null, csrc: a.cname ? a.toks[a.ci - 1].text : null, type: a.ctype, inTx } });
          }
        } else if (a.kind === 'validate') {
          checks.forEach((c) => {
            if (c.name && c.name === a.cname) c.valid = true;
          });
          raise('SHARE UPDATE EXCLUSIVE', 'table scan, writes continue');
        } else if (a.kind === 'drop-constraint') {
          st.checks.set(d.tkey, checks.filter((c) => c.name !== a.cname));
          if (!onNewTable) raise('ACCESS EXCLUSIVE', 'brief');
        } else if (a.kind === 'rename-table') {
          if (st.created.delete(d.tkey)) st.created.add(`${d.tkey.split('\u0001')[0]}\u0001${a.to}`);
          if (!onNewTable) raise('ACCESS EXCLUSIVE', 'brief');
        } else if (a.kind === 'alter-type') {
          if (!onNewTable) raise('ACCESS EXCLUSIVE', 'table rewrite');
          if (!onNewTable) addAt('SG-004', a.first, a.toks[Math.min(a.toks.length - 1, a.typeIdx - 1)], `ALTER COLUMN ${short(a.name)} TYPE on ${short(d.table)} can rewrite the whole table under an ACCESS EXCLUSIVE lock`, { stmtIndex: si, lock: 'ACCESS EXCLUSIVE', meta: { column: a.name, table: d.table } });
        } else if (a.kind === 'add-column') {
          const aw = a.w;
          const depth0 = (i) => a.toks[i].depth === a.first.depth;
          const serial = SERIAL_TYPES.has(aw[a.typeIdx]);
          const notNull = a.toks.some((x, i) => depth0(i) && W(x) === 'NOT' && W(a.toks[i + 1]) === 'NULL');
          const defIdx = a.toks.findIndex((x, i) => depth0(i) && W(x) === 'DEFAULT');
          const generated = a.toks.some((x, i) => depth0(i) && W(x) === 'GENERATED');
          const after = defIdx >= 0 ? a.toks[defIdx + 2] : null;
          // DEFAULT NULL populates nothing; any expression we cannot evaluate still counts as a default
          const nullDefault = defIdx >= 0 && W(a.toks[defIdx + 1]) === 'NULL' && (!after || isPunct(after, ')') || isPunct(after, ':') || (after.type === 'word' && COLUMN_STOP.has(after.upper)));
          let volatileFn = null;
          let volatileName = '';
          if (defIdx >= 0) {
            for (let i = defIdx + 1; i < a.toks.length; i++) {
              const x = a.toks[i];
              if (depth0(i) && x.type === 'word' && COLUMN_STOP.has(x.upper)) break;
              const nm = x.type === 'word' ? x.text.toLowerCase() : x.type === 'qident' ? x.value : ''; // quoted names match exactly
              if (nm && isPunct(a.toks[i + 1], '(') && VOLATILE_FUNCS.has(nm)) {
                volatileFn = x;
                volatileName = nm;
                break;
              }
            }
          }
          if (!onNewTable) raise('ACCESS EXCLUSIVE', volatileFn || serial || generated ? 'table rewrite' : 'brief');
          if (!onNewTable && notNull && (defIdx < 0 || nullDefault) && !serial && !generated) {
            addAt('SG-005', a.first, a.toks[Math.min(a.toks.length - 1, a.typeIdx)], `ADD COLUMN ${short(a.name)} NOT NULL without a ${nullDefault ? 'non-null ' : ''}DEFAULT fails on a table that already has rows`, { stmtIndex: si, meta: { column: a.name, table: d.table } });
          }
          if (!onNewTable && (volatileFn || serial)) {
            const hit = volatileFn || a.toks[a.typeIdx];
            addAt('SG-006', a.first, hit, `ADD COLUMN ${short(a.name)} with ${volatileFn ? `volatile DEFAULT ${volatileFn.text}()` : `the ${a.toks[a.typeIdx].text} type (implicit nextval default)`} rewrites the whole table under ACCESS EXCLUSIVE`, { stmtIndex: si, lock: 'ACCESS EXCLUSIVE', meta: { column: a.name, fn: volatileFn ? volatileName : a.toks[a.typeIdx].text.toLowerCase(), table: d.table } });
          }
          if (dialect === 'postgres') typeFootguns(a.toks, a.typeIdx, si, addAt);
        } else if (a.kind === 'set-not-null') {
          if (!onNewTable) raise('ACCESS EXCLUSIVE', 'table scan');
          if (!onNewTable && !checks.some((c) => c.valid && c.cols.has(a.name))) {
            addAt('SG-007', a.first, a.toks[a.toks.length - 1], `SET NOT NULL on ${short(d.table)}.${short(a.name)} scans the whole table under ACCESS EXCLUSIVE and no validated CHECK (${short(a.name)} IS NOT NULL) guard exists`, { stmtIndex: si, lock: 'ACCESS EXCLUSIVE', meta: { column: a.name, table: d.table } });
          }
        } else if (a.kind === 'drop-column') {
          if (!onNewTable) raise('ACCESS EXCLUSIVE', 'brief');
          addAt('SG-008', a.first, a.toks[Math.min(a.toks.length - 1, 1)], `DROP COLUMN on ${short(d.table)} permanently deletes data`, { stmtIndex: si, explicitOnly: true, meta: { what: 'DROP COLUMN', table: d.table } });
        } else if (!onNewTable) raise('ACCESS EXCLUSIVE', 'brief');
        if (a.kind === 'alter-type' && dialect === 'postgres') typeFootguns(a.toks, a.typeIdx, si, addAt);
      }
      lockPush(d, level, hold, `ALTER TABLE ${d.table}`);
    }

    // ----- DROP TABLE / TRUNCATE: every target counts, a new table never hides an existing one
    if (d.kind === 'drop-table' || d.kind === 'truncate') {
      const what = d.kind === 'drop-table' ? 'DROP TABLE' : 'TRUNCATE';
      if (old.length) {
        const names = d.targets.filter((x) => !isNew(x.key)).map((x) => x.name).join(', ');
        lockPush(d, 'ACCESS EXCLUSIVE', 'brief', `${what} ${names}`);
        addAt('SG-008', t[0], t[Math.min(1, t.length - 1)], `${what} ${short(names)} permanently deletes data`, { stmtIndex: si, explicitOnly: true, meta: { what, table: names } });
      }
      if (d.kind === 'drop-table') d.targets.forEach((x) => st.created.delete(x.key));
    }

    // ----- UPDATE / DELETE without WHERE: each data-modifying clause on its own, predicate read before RETURNING / ORDER BY / LIMIT
    for (const c of d.dml || []) {
      const kw = t[c.at];
      const wi = t.findIndex((x, i) => i > c.at && i < c.end && x.depth === kw.depth && W(x) === 'WHERE');
      let trivial = false;
      if (wi >= 0) {
        let e = wi + 1;
        while (e < c.end && !(t[e].depth === kw.depth && ['RETURNING', 'ORDER', 'LIMIT'].includes(W(t[e])))) e++;
        const p = stripParens(t.slice(wi + 1, e));
        trivial = (p.length === 1 && W(p[0]) === 'TRUE') || (p.length === 3 && p[0].type === 'number' && isPunct(p[1], '=') && p[2].type === 'number' && p[0].text === p[2].text);
      }
      if (wi < 0 || trivial) addAt('SG-009', kw, kw, `${kw.upper} ${wi < 0 ? 'without a WHERE clause' : 'with an always-true WHERE'} touches every row in the table`, { stmtIndex: si, meta: { trivial } });
    }

    // ----- CREATE TABLE
    if (d.kind === 'create-table') {
      if (!d.ifNot) st.created.add(d.tkey); // IF NOT EXISTS may find an existing table, so it proves nothing
      const fks = [];
      const uniqueLeads = [];
      for (const el of d.elements) {
        const ew = el.map(W);
        if (ew[0] === 'LIKE') continue;
        const colsAfter = (from) => {
          const names = [];
          for (let i = from + 1; i < el.length && !isPunct(el[i], ')'); i++) if (el[i].type === 'word' || el[i].type === 'qident') names.push(identName(el[i]));
          return names;
        };
        if (TABLE_CONSTRAINT_START.has(ew[0])) {
          const k = ew[0] === 'CONSTRAINT' ? 2 : 0;
          const open = el.findIndex((x, i) => i >= k && isPunct(x, '('));
          if (ew[k] === 'FOREIGN' && ew[k + 1] === 'KEY' && open >= 0) fks.push({ cols: colsAfter(open), at: el[k], endTok: el[open] });
          else if ((ew[k] === 'PRIMARY' || ew[k] === 'UNIQUE') && open >= 0) uniqueLeads.push(colsAfter(open));
          continue;
        }
        const nameTok = el[0];
        const col = identName(nameTok);
        for (let i = 1; i < el.length; i++) {
          if (el[i].depth !== nameTok.depth) continue;
          if (ew[i] === 'REFERENCES') fks.push({ cols: [col], at: nameTok, endTok: el[i] });
          if ((ew[i] === 'PRIMARY' && ew[i + 1] === 'KEY') || ew[i] === 'UNIQUE') uniqueLeads.push([col]);
        }
        if (dialect === 'postgres') typeFootguns(el, 1, si, addAt);
      }
      for (const fk of fks) {
        const n = fk.cols.length;
        const covers = (cols) => cols.length >= n && new Set(cols.slice(0, n)).size === n && fk.cols.every((c) => cols.slice(0, n).includes(c));
        // a partial index counts only when its predicate keeps every non-null reference (col IS NOT NULL on FK columns)
        const usable = (ix) => {
          if (!ix.pred) return true;
          const g = nullGuards(ix.pred);
          return g.pure && [...g.cols].every((c) => fk.cols.includes(c));
        };
        const have = indexes.some((ix) => ix.key === d.tkey && covers(ix.cols.map((c) => c || '')) && usable(ix)) || uniqueLeads.some((u) => covers(u));
        if (!have) addAt('SG-012', fk.at, fk.endTok, `Foreign key column${n > 1 ? 's' : ''} ${fk.cols.map((c) => short(c)).join(', ')} on ${short(d.table)} ${n > 1 ? 'have' : 'has'} no matching index in this migration`, { stmtIndex: si, meta: { table: d.table, columns: fk.cols } });
      }
    }

    // ----- CREATE VIEW
    if (d.kind === 'create-view') {
      for (let i = 1; i < t.length; i++) {
        if (!(t[i].type === 'punct' && t[i].text === '*')) continue;
        const prev = t[i - 1];
        const next = t[i + 1];
        let starItem = false;
        if (W(prev) === 'SELECT' || W(prev) === 'DISTINCT' || W(prev) === 'ALL' || isPunct(prev, ',') || isPunct(prev, '.')) starItem = true;
        else if (isPunct(prev, ')')) {
          let depth = 0;
          let j = i - 1;
          for (; j >= 0; j--) {
            if (isPunct(t[j], ')')) depth++;
            else if (isPunct(t[j], '(') && --depth === 0) break;
          }
          if (j >= 2 && W(t[j - 1]) === 'ON' && W(t[j - 2]) === 'DISTINCT') starItem = true;
        }
        const nextOk = !next || isPunct(next, ',') || isPunct(next, ')') || W(next) === 'FROM' || W(next) === 'UNION' || W(next) === 'INTERSECT' || W(next) === 'EXCEPT' || W(next) === 'WHERE';
        if (starItem && nextOk) addAt('SG-014', t[i], t[i], dialect === 'sqlite' ? 'SELECT * inside a view hides its column list; SQLite re-expands the star whenever the view is used, so the view silently gains or loses columns when its tables change' : 'SELECT * inside a view freezes its column list at creation time', { stmtIndex: si });
      }
    }

    // ----- SG-015 secrets (any statement)
    const flagged = new Set();
    for (let i = 0; i < t.length; i++) {
      const x = t[i];
      if (x.type === 'word' && x.upper === 'PASSWORD') {
        const v = t[i + 1];
        if (v && (v.type === 'string' || v.type === 'dollar') && !PLACEHOLDER_LITERAL.test(String(v.value).trim())) {
          addAt('SG-015', x, v, 'A literal password is hardcoded in this statement (value hidden)', { stmtIndex: si, meta: { kind: 'password' } });
          flagged.add(v);
          continue;
        }
      }
      if ((x.type === 'string' || x.type === 'dollar') && !flagged.has(x) && SECRET_LITERAL.test(String(x.value))) {
        addAt('SG-015', x, x, 'A string literal that looks like an API key or private key is hardcoded in this statement (value hidden)', { stmtIndex: si, meta: { kind: 'token' } });
      }
    }
  }

  // ---- SG-010 / SG-011: once per file, at the first statement that runs without the protection
  const pgFile = dialect === 'postgres';
  if (pgFile && firstLockDdl) {
    const f0 = firstLockDdl.t[0];
    addAt('SG-010', f0, f0, 'DDL runs without a prior SET lock_timeout; if it waits for a lock it blocks every query queued behind it', { stmtIndex: firstLockDdl.stmt.index, fixable: statements.length > 0, meta: { firstStmt: statements[0] ? statements[0].index : 0 } });
  }
  if (pgFile && firstTimeoutStmt) {
    const f0 = firstTimeoutStmt.t[0];
    addAt('SG-011', f0, f0, 'No statement_timeout is in effect when this migration first runs a heavy statement, so one unexpected scan can run unbounded', { stmtIndex: firstTimeoutStmt.stmt.index });
  }

  // ---- dialect filter, ignores, ordering
  const fileIgnore = parsed.directives.file;
  const lineDirs = parsed.directives.lines;
  const stmtAt = (idx) => (idx >= 0 ? statements[idx] : null);
  const suppressed = [];
  const findings = [];
  for (const f of raw) {
    if (!RULE_BY_ID[f.ruleId].dialects.includes(dialect)) continue;
    const explicit = !!f.explicitOnly;
    if (ignoreSet.has(f.ruleId)) {
      suppressed.push(f);
      continue;
    }
    if (fileIgnore.rules.has(f.ruleId) || (fileIgnore.all && !explicit)) {
      suppressed.push(f);
      continue;
    }
    const st = stmtAt(f.stmtIndex === undefined ? -1 : f.stmtIndex);
    const hit = lineDirs.some((dir) => {
      if (!(dir.rules.has(f.ruleId) || (dir.all && !explicit))) return false;
      const near = (ln) => dir.line === ln || dir.endLine + 1 === ln;
      return near(f.line) || (st && (near(st.line) || st.endLine === dir.line));
    });
    if (hit) {
      suppressed.push(f);
      continue;
    }
    findings.push(f);
  }
  findings.sort((a, b) => a.line - b.line || a.col - b.col || (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0));
  const counts = { error: 0, warning: 0, info: 0 };
  findings.forEach((f) => (counts[f.severity] += 1));
  const highestLock = locks.reduce((m, l) => (LOCK_ORDER.indexOf(l.level) > LOCK_ORDER.indexOf(m) ? l.level : m), 'NONE');
  return { findings, counts, locks, highestLock, suppressed, dialect, parsed, statementCount: statements.length, syntaxErrors };
}

function typeFootguns(toks, from, stmtIndex, addAt) {
  if (!toks[from]) return;
  for (let i = from; i < toks.length; i++) {
    const x = toks[i];
    if (x.type !== 'word') continue;
    if (['NOT', 'NULL', 'DEFAULT', 'CHECK', 'REFERENCES', 'CONSTRAINT', 'PRIMARY', 'UNIQUE', 'GENERATED', 'COLLATE'].includes(x.upper) && x.depth === toks[from].depth) break;
    if (x.upper === 'VARCHAR' && isPunct(toks[i + 1], '(')) {
      addAt('SG-013', x, toks[i + 1], 'varchar(n) adds a length limit that later needs a migration; text (with a CHECK if needed) is just as fast', { stmtIndex, meta: { kind: 'varchar' } });
      return;
    }
    if (x.upper === 'CHAR' && isPunct(toks[i + 1], '(')) {
      addAt('SG-013', x, toks[i + 1], 'char(n) pads values with spaces and adds a length limit; use text', { stmtIndex, meta: { kind: 'char' } });
      return;
    }
    if (x.upper === 'CHARACTER') {
      const varying = W(toks[i + 1]) === 'VARYING';
      const par = toks[i + (varying ? 2 : 1)];
      if (isPunct(par, '(')) {
        addAt('SG-013', x, par, `character${varying ? ' varying' : ''}(n) adds a length limit that later needs a migration; use text`, { stmtIndex, meta: { kind: varying ? 'varchar' : 'char' } });
        return;
      }
    }
    if (x.upper === 'TIMESTAMP') {
      let j = i + 1;
      if (isPunct(toks[j], '(')) {
        while (j < toks.length && !isPunct(toks[j], ')')) j++;
        j++;
      }
      if (W(toks[j]) === 'WITH' && W(toks[j + 1]) === 'TIME' && W(toks[j + 2]) === 'ZONE') return;
      addAt('SG-013', x, toks[Math.max(i, j - 1)], 'timestamp without time zone drops time-zone meaning; use timestamptz', { stmtIndex, meta: { kind: 'timestamp' } });
      return;
    }
  }
}

function isSqlDoc(fsPath, languageId) {
  const p = String(fsPath || '').toLowerCase();
  return /\.(sql|psql|pgsql)$/.test(p) || ['sql', 'postgres', 'pgsql', 'psql'].includes(String(languageId || '').toLowerCase());
}

module.exports = { RULES, RULE_BY_ID, LOCK_ORDER, audit, describe, timeoutEffect, isSqlDoc };
