'use strict';

/**
 * SQLGuard SQL tokenizer and statement splitter. Zero dependencies.
 *
 * Every rule and every auto-fix works on the tokens produced here, never on raw text, so a keyword inside a
 * comment, a string literal, a quoted identifier or a dollar-quoted function body can never match a rule or be edited.
 *
 * Handled: `--` and nested block comments, '...' strings with '' (and backslash in E'...', the E belongs to the token), "..." and `...`
 * identifiers (plus [..] in SQLite), Postgres dollar quotes ($$..$$, $tag$..$tag$), $1 parameters, CRLF, a UTF-8 BOM, and statement
 * splitting on `;` only outside all of the above (plus BEGIN ATOMIC / trigger bodies and CREATE RULE (..;..)).
 */

const WORD_START = /[A-Za-z_\u0080-￿]/;
const WORD_PART = /[A-Za-z0-9_$\u0080-￿]/;
const DIGIT = /[0-9]/;
const TAG_START = /[A-Za-z_\u0080-￿]/;
const TAG_PART = /[A-Za-z0-9_\u0080-￿]/;

/** Offsets of every line start (a line ends at \n; a preceding \r belongs to the line). */
function lineStarts(text) {
  const out = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) out.push(i + 1);
  return out;
}

function tokenize(input, dialect) {
  const text = String(input == null ? '' : input);
  const bom = text.charCodeAt(0) === 0xfeff;
  const starts = lineStarts(text);
  const tokens = [];
  const errors = [];

  // Binary search: offset -> { line (1-based), col (0-based, BOM not counted) }
  const posOf = (off) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= off) lo = mid;
      else hi = mid - 1;
    }
    return { line: lo + 1, col: off - starts[lo] - (lo === 0 && bom && off > 0 ? 1 : 0) };
  };
  const push = (type, start, end, extra) => {
    const a = posOf(start);
    const b = posOf(end);
    const tok = Object.assign({ type, text: text.slice(start, end), start, end, line: a.line, col: a.col, endLine: b.line, endCol: b.col }, extra);
    tokens.push(tok);
    return tok;
  };
  const fail = (start, end, message) => {
    const a = posOf(start);
    const b = posOf(Math.max(start + 1, Math.min(end, text.length)));
    errors.push({ message, start, line: a.line, col: a.col, endLine: b.line, endCol: b.col });
  };

  let i = bom ? 1 : 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    const c2 = text[i + 1];
    if (c === '\n' || c === ' ' || c === '\t' || c === '\r' || c === '\f' || c === '\v' || c === ' ') {
      let j = i + 1;
      while (j < n && /[\n \t\r\f\v ]/.test(text[j])) j++;
      i = j;
      continue;
    }
    if (c === '-' && c2 === '-') {
      let j = i + 2;
      while (j < n && text[j] !== '\n') j++;
      push('comment', i, j, { kind: 'line', body: text.slice(i + 2, j).replace(/\r$/, '') });
      i = j;
      continue;
    }
    if (c === '/' && c2 === '*') {
      let depth = 1;
      let j = i + 2;
      while (j < n && depth > 0) {
        if (text[j] === '/' && text[j + 1] === '*') {
          depth++;
          j += 2;
        } else if (text[j] === '*' && text[j + 1] === '/') {
          depth--;
          j += 2;
        } else j++;
      }
      if (depth > 0) {
        fail(i, n, 'Unterminated /* block comment');
        push('comment', i, n, { kind: 'block', body: text.slice(i + 2), unterminated: true });
        i = n;
      } else {
        push('comment', i, j, { kind: 'block', body: text.slice(i + 2, j - 2) });
        i = j;
      }
      continue;
    }
    if (c === "'") {
      const prev = tokens[tokens.length - 1];
      const escape = !!prev && prev.type === 'word' && /^e$/i.test(prev.text) && prev.end === i;
      const from = escape ? tokens.pop().start : i; // the E introducer belongs to the string token
      let j = i + 1;
      let closed = false;
      while (j < n) {
        if (escape && text[j] === '\\') {
          j += 2;
          continue;
        }
        if (text[j] === "'") {
          if (text[j + 1] === "'") {
            j += 2;
            continue;
          }
          closed = true;
          j++;
          break;
        }
        j++;
      }
      if (!closed) {
        fail(i, n, "Unterminated string literal (missing closing ')");
        push('string', from, n, { value: text.slice(i + 1), unterminated: true });
        i = n;
      } else {
        push('string', from, j, { value: text.slice(i + 1, j - 1).replace(/''/g, "'") });
        i = j;
      }
      continue;
    }
    if (c === '"' || c === '`' || (c === '[' && dialect === 'sqlite')) {
      const q = c === '[' ? ']' : c; // SQLite [bracket] identifiers: no doubled-quote escape
      let j = i + 1;
      let closed = false;
      while (j < n) {
        if (text[j] === q) {
          if (text[j + 1] === q && q === c) {
            j += 2;
            continue;
          }
          closed = true;
          j++;
          break;
        }
        j++;
      }
      if (!closed) {
        fail(i, n, `Unterminated quoted identifier (missing closing ${q})`);
        push('qident', i, n, { value: text.slice(i + 1), unterminated: true });
        i = n;
      } else {
        push('qident', i, j, { value: c === '[' ? text.slice(i + 1, j - 1) : text.slice(i + 1, j - 1).split(c + c).join(c) });
        i = j;
      }
      continue;
    }
    if (c === '$') {
      let k = i + 1;
      if (k < n && TAG_START.test(text[k])) {
        k++;
        while (k < n && TAG_PART.test(text[k])) k++;
      }
      if (text[k] === '$') {
        const tag = text.slice(i, k + 1);
        const close = text.indexOf(tag, k + 1);
        if (close === -1) {
          fail(i, n, `Unterminated dollar-quoted string (missing closing ${tag})`);
          push('dollar', i, n, { tag, value: text.slice(k + 1), unterminated: true });
          i = n;
        } else {
          push('dollar', i, close + tag.length, { tag, value: text.slice(k + 1, close) });
          i = close + tag.length;
        }
        continue;
      }
      if (DIGIT.test(text[i + 1] || '')) {
        let j = i + 1;
        while (j < n && DIGIT.test(text[j])) j++;
        push('param', i, j);
        i = j;
        continue;
      }
      push('punct', i, i + 1);
      i++;
      continue;
    }
    if (WORD_START.test(c)) {
      let j = i + 1;
      while (j < n && WORD_PART.test(text[j])) j++;
      push('word', i, j, { upper: text.slice(i, j).toUpperCase() });
      i = j;
      continue;
    }
    if (DIGIT.test(c) || (c === '.' && DIGIT.test(c2 || ''))) {
      let j = i + 1;
      while (j < n && /[0-9._]/.test(text[j])) j++;
      if ((text[j] === 'e' || text[j] === 'E') && /[0-9+-]/.test(text[j + 1] || '')) {
        j += 2;
        while (j < n && DIGIT.test(text[j])) j++;
      }
      push('number', i, j);
      i = j;
      continue;
    }
    push('punct', i, i + 1);
    i++;
  }
  return { text, bom, tokens, errors, starts };
}

const isSig = (t) => t.type !== 'comment';

/** True if `t` is the unquoted keyword `kw` (strings, quoted identifiers and dollar bodies never are). */
function isWord(t, kw) {
  return !!t && t.type === 'word' && t.upper === kw;
}

function isPunct(t, ch) {
  return !!t && t.type === 'punct' && t.text === ch;
}

/** Normalise an identifier token: unquoted -> lower case, quoted -> exact content. */
function identName(t) {
  if (!t) return '';
  if (t.type === 'qident') return t.value;
  if (t.type === 'word') return t.text.toLowerCase();
  return '';
}

/** Parse `a.b.c` starting at index i of toks; returns { name, parts, next } (name = dotted normalised). */
function readQualified(toks, i) {
  const parts = [];
  const src = [];
  let j = i;
  while (j < toks.length && (toks[j].type === 'word' || toks[j].type === 'qident')) {
    parts.push(identName(toks[j]));
    src.push(toks[j].text);
    if (isPunct(toks[j + 1], '.') && toks[j + 2] && (toks[j + 2].type === 'word' || toks[j + 2].type === 'qident')) j += 2;
    else {
      j++;
      break;
    }
  }
  return { name: parts.join('.'), parts, src: src.join('.'), next: j };
}

/**
 * Split significant tokens into statements on `;` (never inside strings, comments, quoted identifiers or dollar bodies).
 * Each statement gets `tokens` (comments removed) with a `depth` on every token, and its own source span.
 */
function splitStatements(tokens) {
  const statements = [];
  let cur = [];
  let depth = 0;
  let block = 0; // BEGIN ... END body of CREATE FUNCTION ... BEGIN ATOMIC / CREATE TRIGGER (SQLite)
  let blockKind = null;
  const flush = (semi) => {
    if (!cur.length && !semi) return;
    if (cur.length) {
      const first = cur[0];
      const last = cur[cur.length - 1];
      statements.push({ index: statements.length, tokens: cur, start: first.start, end: (semi || last).end, line: first.line, col: first.col, endLine: (semi || last).endLine, endCol: (semi || last).endCol, semi: !!semi });
    }
    cur = [];
    depth = 0;
    block = 0;
    blockKind = null;
  };
  for (const raw of tokens) {
    if (!isSig(raw)) continue;
    const t = raw;
    if (t.type === 'punct' && t.text === ';') {
      const isRule = cur.length >= 2 && isWord(cur[0], 'CREATE') && (cur.slice(0, 5).some((x) => isWord(x, 'RULE')));
      if (block > 0 || (isRule && depth > 0)) {
        cur.push(Object.assign(t, { depth }));
        continue;
      }
      flush(t);
      continue;
    }
    if (t.type === 'punct' && t.text === '(') {
      t.depth = depth;
      depth++;
      cur.push(t);
      continue;
    }
    if (t.type === 'punct' && t.text === ')') {
      depth = Math.max(0, depth - 1);
      t.depth = depth;
      cur.push(t);
      continue;
    }
    t.depth = depth;
    cur.push(t);
    if (t.type === 'word' && cur[0] && isWord(cur[0], 'CREATE')) {
      const head = cur.slice(0, 8);
      const isTrigger = head.some((x) => isWord(x, 'TRIGGER'));
      const isRoutine = head.some((x) => isWord(x, 'FUNCTION') || isWord(x, 'PROCEDURE'));
      if (block === 0 && t.upper === 'BEGIN' && depth === 0) {
        if (isTrigger) {
          block = 1;
          blockKind = 'trigger';
        } else if (isRoutine) blockKind = 'maybe-atomic';
      } else if (blockKind === 'maybe-atomic' && t.upper === 'ATOMIC' && isWord(cur[cur.length - 2], 'BEGIN')) {
        block = 1;
        blockKind = 'atomic';
      } else if (block > 0 && t.upper === 'CASE') block++;
      else if (block > 0 && t.upper === 'END') block--;
    }
  }
  flush(null);
  return statements;
}

/** Collect `sqlguard-ignore` / `sqlguard-ignore-file` directives from real comments only. */
function collectDirectives(tokens) {
  const lines = [];
  const file = { all: false, rules: new Set() };
  const re = /\bsqlguard-ignore(-file)?\b((?:[\s,]+SG-\d{3})*)/gi;
  for (const t of tokens) {
    if (t.type !== 'comment') continue;
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(t.body))) {
      const rules = (m[2].match(/SG-\d{3}/gi) || []).map((r) => r.toUpperCase());
      if (m[1]) {
        if (rules.length) rules.forEach((r) => file.rules.add(r));
        else file.all = true;
      } else {
        lines.push({ line: t.line, endLine: t.endLine, all: rules.length === 0, rules: new Set(rules) });
      }
    }
  }
  return { lines, file };
}

function parseSql(input, dialect) {
  const tk = tokenize(input, dialect);
  const statements = splitStatements(tk.tokens);
  const directives = collectDirectives(tk.tokens);
  return { text: tk.text, bom: tk.bom, tokens: tk.tokens, errors: tk.errors, statements, directives, starts: tk.starts };
}

module.exports = { tokenize, splitStatements, collectDirectives, parseSql, isWord, isPunct, identName, readQualified, lineStarts };
