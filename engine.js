/* Black Ice CryoIndex - SPL engine (client-side, no dependencies) */
(function (root) {
'use strict';
const pad = (n, l = 2) => String(n).padStart(l, '0');
const toNum = v => typeof v === 'number' ? (isNaN(v) ? null : v) : (typeof v === 'string' && v.trim() !== '' && isFinite(v) ? Number(v) : null);
const cmp = (a, b) => { const x = toNum(a), y = toNum(b); if (x !== null && y !== null) return x - y; a = String(a).toLowerCase(); b = String(b).toLowerCase(); return a < b ? -1 : a > b ? 1 : 0; };
const truthy = v => v === true || (typeof v === 'number' && v !== 0 && !isNaN(v)) || (typeof v === 'string' && v.toLowerCase() === 'true');
const isVis = k => k[0] !== '_';
const err = (cmd, msg) => new Error("Error in '" + cmd + "' command: " + msg);
const ESC = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const unq = s => (s.length > 1 && s[0] === '"' && s[s.length - 1] === '"') ? s.slice(1, -1).replace(/\\(["\\])/g, '$1') : s;

/* ---------- time ---------- */
function fmtTime(sec, f) {
  const d = new Date(sec * 1000), M = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
  const o = { Y: d.getUTCFullYear(), m: pad(d.getUTCMonth() + 1), d: pad(d.getUTCDate()), H: pad(d.getUTCHours()), M: pad(d.getUTCMinutes()), S: pad(d.getUTCSeconds()), b: M[d.getUTCMonth()] };
  o.F = o.Y + '-' + o.m + '-' + o.d; o.T = o.H + ':' + o.M + ':' + o.S;
  return (f || '%Y-%m-%d %H:%M:%S').replace(/%([YmdHMSbFT])/g, (_, c) => o[c]);
}
function strptime(s, fmt) {
  if (s == null) return null;
  const k = [], map = { Y: '(\\d{4})', m: '(\\d{1,2})', d: '(\\d{1,2})', H: '(\\d{1,2})', M: '(\\d{1,2})', S: '(\\d{1,2})' };
  let re = '';
  for (let i = 0; i < fmt.length; i++) {
    if (fmt[i] === '%' && map[fmt[i + 1]]) { re += map[fmt[++i]]; k.push(fmt[i]); } else re += ESC(fmt[i]);
  }
  const m = new RegExp('^' + re + '$').exec(String(s).trim()); if (!m) return null;
  const v = { Y: 1970, m: 1, d: 1, H: 0, M: 0, S: 0 }; k.forEach((c, i) => v[c] = +m[i + 1]);
  return Date.UTC(v.Y, v.m - 1, v.d, v.H, v.M, v.S) / 1000;
}
const ip2n = s => { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s)); return m ? (((+m[1] << 24) >>> 0) + (+m[2] << 16) + (+m[3] << 8) + +m[4]) : null; };
function cidrmatch(c, ip) {
  const [n, b] = String(c).split('/'), a = ip2n(n), x = ip2n(ip); if (a === null || x === null) return false;
  const bits = b === undefined ? 32 : +b, mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
  return ((a & mask) >>> 0) === ((x & mask) >>> 0);
}
const reCache = {};
function mkre(p, cmd) {
  const key = (cmd || '') + '\u0001' + p; if (reCache[key]) return reCache[key];
  let f = ''; if (p.startsWith('(?i)')) { p = p.slice(4); f = 'i'; }
  try { return reCache[key] = new RegExp(p, f); } catch (e) { throw err(cmd || 'regex', 'Encountered the following error while compiling the regex \'' + p + '\': ' + e.message); }
}

/* ---------- CSV + events ---------- */
function parseCSV(t) {
  t = t.replace(/^\uFEFF/, ''); const rows = []; let r = [], c = '', q = false;
  for (let i = 0; i < t.length; i++) {
    const ch = t[i];
    if (q) { if (ch === '"') { if (t[i + 1] === '"') { c += '"'; i++; } else q = false; } else c += ch; }
    else if (ch === '"') q = true;
    else if (ch === ',') { r.push(c); c = ''; }
    else if (ch === '\n' || ch === '\r') { if (ch === '\r' && t[i + 1] === '\n') i++; r.push(c); c = ''; if (r.length > 1 || r[0] !== '') rows.push(r); r = []; }
    else c += ch;
  }
  if (c !== '' || r.length) { r.push(c); rows.push(r); }
  return rows;
}
function toEvents(csv, meta) {
  const rows = parseCSV(csv), hdr = rows.shift().map(h => h.trim());
  if (hdr.indexOf('Raw_Log') < 0) throw new Error('Not a valid CSV for this sourcetype: header field Raw_Log was not found.');
  const ev = rows.map(r => {
    const o = {}; hdr.forEach((h, j) => o[h] = r[j] === undefined ? '' : r[j]);
    let y = 1970, mo = 1, d = 1, H = 0, M = 0, S = 0, m;
    if ((m = /^(\d{1,2})\/(\d{1,2})\/(\d{4})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?$/.exec(o.Event_Time || ''))) { mo = +m[1]; d = +m[2]; y = +m[3]; H = +m[4]; M = +m[5]; S = +(m[6] || 0); }
    else if ((m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?/.exec(o.Event_Time || ''))) { y = +m[1]; mo = +m[2]; d = +m[3]; H = +m[4]; M = +m[5]; S = +(m[6] || 0); }
    const sl = /^[A-Z][a-z]{2}\s+\d{1,2}\s+(\d{2}):(\d{2}):(\d{2})/.exec(o.Raw_Log || '');
    if (sl && +sl[1] === H && +sl[2] === M) S = +sl[3];
    const t = Date.UTC(y, mo - 1, d, H, M, S) / 1000;
    o.Event_Time = fmtTime(t);
    o.host = meta.host; o.index = meta.index; o.source = meta.source; o.sourcetype = meta.sourcetype;
    o._time = t; o._raw = o.Raw_Log; o._all = hdr.map(h => o[h]).join(' ');
    return o;
  });
  return ev.sort((a, b) => b._time - a._time || (+b.Event_ID || 0) - (+a.Event_ID || 0));
}

/* ---------- generic helpers ---------- */
function splitTop(s, sep) {
  const out = []; let cur = '', q = false, d = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { cur += c; if (c === '\\' && i + 1 < s.length) cur += s[++i]; else if (c === '"') q = false; continue; }
    if (c === '"') { q = true; cur += c; continue; }
    if (c === '(') d++; else if (c === ')') d--;
    if (c === sep && d <= 0) { out.push(cur); cur = ''; continue; }
    cur += c;
  }
  out.push(cur); return out;
}
function words(s) { // split on top-level whitespace / commas
  const out = []; let cur = '', q = false, d = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { cur += c; if (c === '\\' && i + 1 < s.length) cur += s[++i]; else if (c === '"') q = false; continue; }
    if (c === '"') { q = true; cur += c; continue; }
    if (c === '(') d++; else if (c === ')') d--;
    if (d <= 0 && (/\s/.test(c) || c === ',')) { if (cur) out.push(cur); cur = ''; continue; }
    cur += c;
  }
  if (cur) out.push(cur); return out;
}

/* ---------- eval expressions ---------- */
const FN = {
  if: (c, a, b) => truthy(c) ? a : b,
  case: (...a) => { for (let i = 0; i + 1 < a.length; i += 2) if (truthy(a[i])) return a[i + 1]; return null; },
  true: () => true, false: () => false, null: () => null,
  isnull: v => v == null, isnotnull: v => v != null,
  match: (s, re) => s != null && mkre(String(re), 'eval').test(String(s)),
  like: (s, p) => s != null && new RegExp('^' + ESC(String(p)).replace(/%/g, '.*').replace(/_/g, '.') + '$', 's').test(String(s)),
  tonumber: v => toNum(v), tostring: v => v == null ? null : String(v),
  round: (x, n) => { x = toNum(x); if (x === null) return null; const m = Math.pow(10, n == null ? 0 : n); return Math.round(x * m) / m; },
  abs: x => (x = toNum(x)) === null ? null : Math.abs(x),
  floor: x => (x = toNum(x)) === null ? null : Math.floor(x), ceiling: x => (x = toNum(x)) === null ? null : Math.ceil(x),
  strptime, strftime: (t, f) => toNum(t) === null ? null : fmtTime(toNum(t), f), cidrmatch,
  len: s => s == null ? null : String(s).length, lower: s => s == null ? null : String(s).toLowerCase(), upper: s => s == null ? null : String(s).toUpperCase(),
  substr: (s, a, n) => s == null ? null : String(s).substr(a - 1 < 0 ? String(s).length + a : a - 1, n == null ? undefined : n),
  replace: (s, re, r) => s == null ? null : String(s).replace(mkre(String(re), 'eval'), r),
  coalesce: (...a) => { for (const v of a) if (v != null && v !== '') return v; return null; },
  min: (...a) => { a = a.filter(v => v != null); return a.length ? a.reduce((x, y) => cmp(x, y) <= 0 ? x : y) : null; },
  max: (...a) => { a = a.filter(v => v != null); return a.length ? a.reduce((x, y) => cmp(x, y) >= 0 ? x : y) : null; }
};
function cmpOp(a, b, op) {
  if (a == null || b == null) return false;
  const x = toNum(a), y = toNum(b);
  if ((typeof a === 'number' || typeof b === 'number') && x !== null && y !== null) { a = x; b = y; }
  else { a = String(a); b = String(b); }
  switch (op) { case '=': case '==': return a === b; case '!=': case '<>': return a !== b; case '<': return a < b; case '>': return a > b; case '<=': return a <= b; case '>=': return a >= b; }
}
function compileExpr(src, cmd) {
  const re = /\s*(?:("(?:[^"\\]|\\.)*")|(\d+(?:\.\d+)?)|([A-Za-z_]\w*)|(==|!=|<>|<=|>=|[-+*/%<>=().,]))/y, T = [];
  re.lastIndex = 0;
  while (re.lastIndex < src.length) {
    if (/^\s*$/.test(src.slice(re.lastIndex))) break;
    const m = re.exec(src); if (!m) throw err(cmd, "Unexpected character in expression near '" + src.slice(re.lastIndex, re.lastIndex + 12) + "'.");
    T.push(m[1] !== undefined ? { k: 's', v: unq(m[1]) } : m[2] !== undefined ? { k: 'n', v: +m[2] } : m[3] !== undefined ? { k: 'i', v: m[3] } : { k: 'o', v: m[4] });
  }
  let p = 0; const pk = () => T[p], isOp = v => pk() && pk().k === 'o' && pk().v === v, isKw = w => pk() && pk().k === 'i' && pk().v.toUpperCase() === w;
  const need = v => { if (!isOp(v)) throw err(cmd, "Expected '" + v + "' in expression: " + src); p++; };
  function pOr() { let l = pAnd(); while (isKw('OR')) { p++; const a = l, b = pAnd(); l = r => truthy(a(r)) || truthy(b(r)); } return l; }
  function pAnd() { let l = pNot(); while (isKw('AND')) { p++; const a = l, b = pNot(); l = r => truthy(a(r)) && truthy(b(r)); } return l; }
  function pNot() { if (isKw('NOT')) { p++; const a = pNot(); return r => !truthy(a(r)); } return pCmp(); }
  function pCmp() {
    let l = pAdd();
    for (;;) {
      const t = pk(); if (!t) return l;
      if (t.k === 'o' && ['==', '=', '!=', '<>', '<', '>', '<=', '>='].includes(t.v)) { p++; const a = l, b = pAdd(), op = t.v; l = r => cmpOp(a(r), b(r), op); }
      else if (isKw('LIKE')) { p++; const a = l, b = pAdd(); l = r => FN.like(a(r), b(r)); }
      else return l;
    }
  }
  function pAdd() {
    let l = pMul();
    while (pk() && pk().k === 'o' && ['+', '-', '.'].includes(pk().v)) {
      const op = pk().v; p++; const a = l, b = pMul();
      l = r => { const x = a(r), y = b(r); if (x == null || y == null) return null; if (op === '.') return String(x) + String(y); const nx = toNum(x), ny = toNum(y); if (op === '+' && (nx === null || ny === null)) return String(x) + String(y); if (nx === null || ny === null) return null; return op === '+' ? nx + ny : nx - ny; };
    }
    return l;
  }
  function pMul() {
    let l = pUn();
    while (pk() && pk().k === 'o' && ['*', '/', '%'].includes(pk().v)) {
      const op = pk().v; p++; const a = l, b = pUn();
      l = r => { const x = toNum(a(r)), y = toNum(b(r)); if (x === null || y === null) return null; if (op === '*') return x * y; if (y === 0) return null; return op === '/' ? x / y : x % y; };
    }
    return l;
  }
  function pUn() { if (isOp('-')) { p++; const a = pUn(); return r => { const x = toNum(a(r)); return x === null ? null : -x; }; } return pPrim(); }
  function pPrim() {
    const t = T[p++]; if (!t) throw err(cmd, 'Unexpected end of expression: ' + src);
    if (t.k === 's' || t.k === 'n') return () => t.v;
    if (t.k === 'o' && t.v === '(') { const e = pOr(); need(')'); return e; }
    if (t.k === 'i') {
      if (isOp('(')) {
        p++; const args = [];
        if (!isOp(')')) { for (;;) { args.push(pOr()); if (isOp(',')) { p++; continue; } break; } }
        need(')'); const f = FN[t.v.toLowerCase()]; if (!f) throw err(cmd, "The eval function '" + t.v + "' is not supported or does not exist.");
        return r => f(...args.map(a => a(r)));
      }
      const n = t.v; return r => r[n] === undefined ? null : r[n];
    }
    throw err(cmd, "Unexpected '" + t.v + "' in expression: " + src);
  }
  const f = pOr(); if (p < T.length) throw err(cmd, "Unexpected '" + T[p].v + "' in expression: " + src);
  return f;
}

/* ---------- search expressions ---------- */
function compileSearch(str, cmd) {
  const re = /\s*("(?:[^"\\]|\\.)*"|\(|\)|!=|>=|<=|=|<|>|[^\s()=!<>"]+)/y, T = [];
  re.lastIndex = 0;
  while (re.lastIndex < str.length) {
    if (/^\s*$/.test(str.slice(re.lastIndex))) break;
    const m = re.exec(str); if (!m) throw err(cmd, 'Unable to parse the search: ' + str.slice(re.lastIndex, re.lastIndex + 20));
    if (m[1] === ',') continue; T.push({ v: m[1][0] === '"' ? unq(m[1]) : m[1], q: m[1][0] === '"' });
  }
  let p = 0, hasIndex = false; const pk = () => T[p], kw = w => pk() && !pk().q && pk().v.toUpperCase() === w;
  const valRe = v => v.indexOf('*') >= 0 ? new RegExp('^' + v.split('*').map(ESC).join('.*') + '$', 'is') : null;
  const valFn = v => { const r = valRe(v), l = v.toLowerCase(); return r ? x => r.test(x) : x => x.toLowerCase() === l; };
  function pOr() { let l = pAnd(); while (kw('OR')) { p++; const a = l, b = pAnd(); l = r => a(r) || b(r); } return l; }
  function pAnd() {
    let l = pNot();
    while (pk() && pk().v !== ')' || (pk() && pk().q)) { if (kw('OR')) break; if (kw('AND')) { p++; continue; } const a = l, b = pNot(); l = r => a(r) && b(r); }
    return l;
  }
  function pNot() { if (kw('NOT')) { p++; const a = pNot(); return r => !a(r); } return pAtom(); }
  function pAtom() {
    const t = T[p++]; if (!t) throw err(cmd, 'Unexpected end of search.');
    if (!t.q && t.v === '(') { const e = pOr(); if (!pk() || pk().v !== ')') throw err(cmd, 'Unbalanced parentheses in search.'); p++; return e; }
    const n = pk();
    if (n && !n.q && ['=', '!=', '<', '>', '<=', '>='].includes(n.v)) {
      p++; const op = n.v, vt = T[p++]; if (!vt) throw err(cmd, "Missing value after '" + t.v + op + "'.");
      const f = t.v; if (f === 'index') hasIndex = true;
      if (op === '=' || op === '!=') {
        const m = valFn(vt.v);
        return op === '=' ? r => r[f] != null && m(String(r[f])) : r => r[f] == null || !m(String(r[f]));
      }
      return r => cmpOp(r[f], vt.v, op);
    }
    if (n && !n.q && n.v.toUpperCase() === 'IN') {
      p++; if (!pk() || pk().v !== '(') throw err(cmd, "Expected '(' after IN."); p++;
      const ms = []; while (pk() && pk().v !== ')') ms.push(valFn(T[p++].v)); p++;
      const f = t.v; if (f === 'index') hasIndex = true;
      return r => r[f] != null && ms.some(m => m(String(r[f])));
    }
    const v = t.v;
    if (v.indexOf('*') >= 0) { const rr = new RegExp('(?<![A-Za-z0-9_])' + v.split('*').map(ESC).join('\\S*'), 'i'); return r => rr.test(r._all); }
    const rr = new RegExp('(?<![A-Za-z0-9_])' + ESC(v) + '(?![A-Za-z0-9_])', 'i'); return r => rr.test(r._all);
  }
  if (!T.length) return { fn: () => true, hasIndex };
  const fn = pOr(); if (p < T.length) throw err(cmd, "Unexpected '" + T[p].v + "' in search.");
  return { fn, hasIndex };
}

/* ---------- aggregation ---------- */
function parseAgg(tok, cmd) {
  const m = /^(\w+)(?:\(([\s\S]*)\))?$/.exec(tok); if (!m) throw err(cmd, "Invalid aggregation '" + tok + "'.");
  return { func: m[1].toLowerCase(), arg: m[2] === undefined ? null : m[2].trim(), name: tok, cmd };
}
function aggGetter(a) {
  if (a.arg === null || a.arg === '') return null;
  const e = /^eval\(([\s\S]*)\)$/.exec(a.arg); if (e) return compileExpr(e[1], a.cmd);
  return r => r[a.arg] === undefined ? null : r[a.arg];
}
function aggregate(a, rows, get) {
  const vals = () => get ? rows.map(get).filter(v => v != null && v !== '') : [];
  switch (a.func) {
    case 'count': if (!get) return rows.length; if (/^eval\(/.test(a.arg)) return rows.filter(r => truthy(get(r))).length; return vals().length;
    case 'dc': case 'distinct_count': return new Set(vals().map(String)).size;
    case 'sum': return vals().reduce((s, v) => s + (toNum(v) || 0), 0);
    case 'avg': case 'mean': { const v = vals().map(toNum).filter(x => x !== null); return v.length ? Math.round(v.reduce((s, x) => s + x, 0) / v.length * 1e6) / 1e6 : null; }
    case 'min': { const v = vals(); return v.length ? v.reduce((x, y) => cmp(x, y) <= 0 ? x : y) : null; }
    case 'max': { const v = vals(); return v.length ? v.reduce((x, y) => cmp(x, y) >= 0 ? x : y) : null; }
    case 'values': return [...new Set(vals().map(String))].sort(cmp);
    case 'list': return vals().map(String);
    case 'first': { const v = vals(); return v.length ? v[0] : null; }
    case 'last': { const v = vals(); return v.length ? v[v.length - 1] : null; }
    case 'earliest': case 'latest': {
      const rs = rows.filter(r => { const v = get(r); return v != null && v !== ''; }); if (!rs.length) return null;
      const b = rs.reduce((x, y) => (a.func === 'earliest' ? y._time < x._time : y._time > x._time) ? y : x); return get(b);
    }
  }
  throw err(a.cmd, "The aggregation function '" + a.func + "' is not supported.");
}
function parseAggs(toks, cmd) {
  const aggs = [], by = []; let i = 0;
  while (i < toks.length && toks[i].toLowerCase() !== 'by') {
    const a = parseAgg(toks[i++], cmd);
    if (i < toks.length && toks[i].toLowerCase() === 'as') { a.name = unq(toks[i + 1]); i += 2; }
    else if (a.arg === null) a.name = a.func;
    a.get = aggGetter(a); aggs.push(a);
  }
  if (i < toks.length) { i++; while (i < toks.length) by.push(toks[i++]); }
  return { aggs, by };
}
function groupRows(rows, by) {
  const g = new Map();
  rows.forEach(r => { if (by.some(b => r[b] == null || r[b] === '')) return; const k = by.map(b => r[b]).join('\u0001'); if (!g.has(k)) g.set(k, []); g.get(k).push(r); });
  return [...g.values()].sort((a, b) => { for (const f of by) { const c = cmp(a[0][f], b[0][f]); if (c) return c; } return 0; });
}

/* ---------- commands ---------- */
const flat = rows => { const o = new Set(); rows.forEach(r => (r._src || [r]).forEach(e => o.add(e))); return [...o]; };
const lastCols = ctx => { if (ctx.cols) return ctx.cols; const s = new Set(); ctx.rows.forEach(r => Object.keys(r).forEach(k => isVis(k) && s.add(k))); return [...s]; };
const wild = (pat, cols) => pat.indexOf('*') < 0 ? [pat] : cols.filter(c => new RegExp('^' + pat.split('*').map(ESC).join('.*') + '$', 'i').test(c));
const CMD = {
  search(a, ctx) { const { fn } = compileSearch(a, 'search'); ctx.rows = ctx.rows.filter(fn); },
  where(a, ctx) { const f = compileExpr(a, 'where'); ctx.rows = ctx.rows.filter(r => truthy(f(r))); },
  eval(a, ctx) {
    const parts = splitTop(a, ',').map(s => { const m = /^\s*([\w.]+)\s*=(?!=)\s*([\s\S]+)$/.exec(s); if (!m) throw err('eval', "Invalid assignment '" + s.trim() + "'."); return [m[1], compileExpr(m[2], 'eval')]; });
    ctx.rows.forEach(r => parts.forEach(([n, f]) => { const v = f(r); if (v == null) delete r[n]; else r[n] = v; }));
    if (ctx.cols) parts.forEach(([n]) => ctx.cols.indexOf(n) < 0 && ctx.cols.push(n));
  },
  rex(a, ctx) {
    const m = /^(?:field\s*=\s*(\S+)\s+)?("(?:[^"\\]|\\.)*")\s*$/.exec(a.trim()); if (!m) throw err('rex', 'Invalid arguments. Usage: rex field=<field> "<regex with (?<name>...)>"');
    const f = m[1] || '_raw', re = mkre(unq(m[2]), 'rex'), added = [];
    ctx.rows.forEach(r => { const x = re.exec(r[f] == null ? '' : String(r[f])); if (x && x.groups) for (const k in x.groups) if (x.groups[k] !== undefined) { r[k] = x.groups[k]; if (added.indexOf(k) < 0) added.push(k); } });
    if (ctx.cols) added.forEach(n => ctx.cols.indexOf(n) < 0 && ctx.cols.push(n));
  },
  regex(a, ctx) {
    const m = /^(?:([\w.]+)\s*(!?=)\s*)?("[\s\S]*"|\S+)\s*$/.exec(a.trim()); if (!m) throw err('regex', 'Invalid arguments.');
    const f = m[1] || '_raw', neg = m[2] === '!=', re = mkre(unq(m[3]), 'regex');
    ctx.rows = ctx.rows.filter(r => { const t = r[f] != null && re.test(String(r[f])); return neg ? !t : t; });
  },
  table(a, ctx) {
    const cols = []; words(a).forEach(w => wild(w, lastCols(ctx)).forEach(c => cols.indexOf(c) < 0 && cols.push(c)));
    ctx.rows = ctx.rows.map(r => { const o = { _time: r._time, _src: r._src || [r] }; cols.forEach(c => { if (r[c] !== undefined) o[c] = r[c]; }); return o; }); ctx.cols = cols; ctx.kind = 'table';
  },
  fields(a, ctx) {
    let ws = words(a), minus = false; if (ws[0] === '-') { minus = true; ws.shift(); } else if (ws[0] === '+') ws.shift();
    else if (ws[0] && ws[0][0] === '-') { minus = true; ws[0] = ws[0].slice(1); }
    const all = lastCols(ctx), sel = []; ws.forEach(w => wild(w, all).forEach(c => sel.push(c)));
    const cols = minus ? all.filter(c => sel.indexOf(c) < 0) : sel.filter(c => all.indexOf(c) >= 0 || true);
    ctx.rows = ctx.rows.map(r => { const o = { _time: r._time, _src: r._src || [r] }; cols.forEach(c => { if (r[c] !== undefined) o[c] = r[c]; }); return o; }); ctx.cols = cols; ctx.kind = 'table';
  },
  rename(a, ctx) {
    const re = /(\S+)\s+AS\s+("[^"]+"|\S+)/gi; let m; const pairs = [];
    while ((m = re.exec(a))) pairs.push([m[1], unq(m[2])]); if (!pairs.length) throw err('rename', 'Usage: rename <field> AS <new name>');
    ctx.rows.forEach(r => pairs.forEach(([o, n]) => { if (r[o] !== undefined) { r[n] = r[o]; delete r[o]; } }));
    if (ctx.cols) ctx.cols = ctx.cols.map(c => { const p = pairs.find(x => x[0] === c); return p ? p[1] : c; });
  },
  head(a, ctx) { const m = /^(?:limit\s*=\s*)?(\d+)?/.exec(a.trim()); ctx.rows = ctx.rows.slice(0, m[1] === undefined ? 10 : +m[1]); },
  tail(a, ctx) { const n = /^\d+$/.test(a.trim()) ? +a.trim() : 10; ctx.rows = ctx.rows.slice(-n).reverse(); },
  dedup(a, ctx) {
    let ws = words(a); if (/^\d+$/.test(ws[0] || '')) ws.shift(); if (!ws.length) throw err('dedup', 'Usage: dedup <field list>');
    const seen = new Set(); ctx.rows = ctx.rows.filter(r => { if (ws.some(f => r[f] == null)) return false; const k = ws.map(f => r[f]).join('\u0001'); if (seen.has(k)) return false; seen.add(k); return true; });
  },
  sort(a, ctx) {
    a = a.replace(/([+-])\s+(?=[\w(])/g, '$1'); let ws = words(a), lim = 10000;
    if (/^\d+$/.test(ws[0] || '')) lim = +ws.shift() || Infinity;
    const keys = ws.map(w => { let d = 1; if (w[0] === '-') { d = -1; w = w.slice(1); } else if (w[0] === '+') w = w.slice(1); const m = /^(?:num|str|auto|ip)\((.+)\)$/.exec(w); return { f: m ? m[1] : w, d }; });
    if (!keys.length) throw err('sort', 'Usage: sort [<count>] <[+|-] field>...');
    ctx.rows = ctx.rows.map((r, i) => [r, i]).sort((x, y) => { for (const k of keys) { const p = x[0][k.f], q = y[0][k.f]; if (p == null && q == null) continue; if (p == null) return 1; if (q == null) return -1; const c = cmp(p, q) * k.d; if (c) return c; } return x[1] - y[1]; }).map(x => x[0]).slice(0, lim);
  },
  stats(a, ctx) {
    const { aggs, by } = parseAggs(words(a), 'stats'); if (!aggs.length) throw err('stats', 'Usage: stats <function>(<field>) [AS name] [by <fields>]');
    let out;
    if (!by.length) { const o = { _time: 0, _src: flat(ctx.rows) }; aggs.forEach(g => o[g.name] = aggregate(g, ctx.rows, g.get)); out = (ctx.rows.length || aggs.some(g => g.func === 'count')) ? [o] : []; }
    else out = groupRows(ctx.rows, by).map(g => { const o = { _time: g[0]._time, _src: flat(g) }; by.forEach(b => o[b] = g[0][b]); aggs.forEach(x => o[x.name] = aggregate(x, g, x.get)); return o; });
    ctx.rows = out; ctx.cols = by.concat(aggs.map(g => g.name)); ctx.kind = 'table';
  },
  eventstats(a, ctx) {
    const { aggs, by } = parseAggs(words(a), 'eventstats'), gs = by.length ? groupRows(ctx.rows, by) : [ctx.rows];
    gs.forEach(g => aggs.forEach(x => { const v = aggregate(x, g, x.get); g.forEach(r => { if (v == null) delete r[x.name]; else r[x.name] = v; }); }));
  },
  streamstats(a, ctx) {
    let cur = true; a = a.replace(/\bcurrent\s*=\s*(\w+)/i, (_, v) => { cur = /^(t|true|1)$/i.test(v); return ''; });
    const { aggs } = parseAggs(words(a), 'streamstats');
    const res = ctx.rows.map((r, i) => aggs.map(x => aggregate(x, ctx.rows.slice(0, cur ? i + 1 : i), x.get)));
    ctx.rows.forEach((r, i) => aggs.forEach((x, j) => { if (res[i][j] == null) delete r[x.name]; else r[x.name] = res[i][j]; }));
  },
  top(a, ctx, rare) {
    const cn = rare ? 'rare' : 'top'; let lim = 10; a = a.replace(/\blimit\s*=\s*(\d+)/i, (_, n) => { lim = +n; return ''; });
    const ws = words(a), bi = ws.findIndex(w => w.toLowerCase() === 'by'), fs = bi < 0 ? ws : ws.slice(0, bi), by = bi < 0 ? [] : ws.slice(bi + 1);
    if (!fs.length) throw err(cn, 'Usage: ' + cn + ' [limit=N] <field> [by <field>]');
    const gs = by.length ? groupRows(ctx.rows, by) : [ctx.rows], out = [];
    gs.forEach(g => {
      const m = new Map(); g.forEach(r => { if (fs.some(f => r[f] == null || r[f] === '')) return; const k = fs.map(f => r[f]).join('\u0001'); if (!m.has(k)) m.set(k, { r, n: 0, rs: [] }); m.get(k).n++; m.get(k).rs.push(r); });
      const tot = [...m.values()].reduce((s, x) => s + x.n, 0);
      let l = [...m.values()].sort((x, y) => rare ? x.n - y.n : y.n - x.n); if (lim) l = l.slice(0, lim);
      l.forEach(x => { const o = { _time: x.r._time, _src: flat(x.rs) }; by.forEach(b => o[b] = x.r[b]); fs.forEach(f => o[f] = x.r[f]); o.count = x.n; o.percent = (x.n / tot * 100).toFixed(6); out.push(o); });
    });
    ctx.rows = out; ctx.cols = by.concat(fs, ['count', 'percent']); ctx.kind = 'table';
  },
  rare(a, ctx) { CMD.top(a, ctx, true); },
  timechart(a, ctx) {
    let span = 300; a = a.replace(/\bspan\s*=\s*(\d+)\s*([smhd])/i, (_, n, u) => { span = +n * { s: 1, m: 60, h: 3600, d: 86400 }[u.toLowerCase()]; return ''; });
    const ws = words(a), bi = ws.findIndex(w => w.toLowerCase() === 'by'); if (!ws.length || !/^count$/i.test(ws[0])) throw err('timechart', 'Only "count" is supported. Usage: timechart [span=5m] count [by <field>]');
    const by = bi < 0 ? null : ws[bi + 1], rows = ctx.rows.filter(r => r._time != null && (!by || r[by] != null));
    if (!rows.length) { ctx.rows = []; ctx.cols = ['_time']; ctx.kind = 'table'; ctx.chart = 'time'; return; }
    const bk = t => Math.floor(t / span) * span, lo = Math.min(...rows.map(r => bk(r._time))), hi = Math.max(...rows.map(r => bk(r._time)));
    const series = by ? [...new Set(rows.map(r => String(r[by])))].sort(cmp) : ['count'], out = [];
    for (let t = lo; t <= hi; t += span) { const o = { _time: t, _ts: fmtTime(t), _src: [], _cells: {} }; series.forEach(s => o[s] = 0); out.push(o); }
    rows.forEach(r => { const o = out[(bk(r._time) - lo) / span], k = by ? String(r[by]) : 'count'; o[k]++; flat([r]).forEach(e => { o._src.push(e); (o._cells[k] = o._cells[k] || []).push(e); }); });
    out.forEach(o => { o._t = o._time; o._time = o._ts; });
    ctx.rows = out; ctx.cols = ['_time'].concat(series); ctx.kind = 'table'; ctx.chart = 'time';
  }
};

function run(spl, events) {
  spl = String(spl || '').replace(/\r/g, '').trim();
  if (!spl) throw new Error('Search is empty. Enter a search such as: index=zero_day_lab');
  const segs = splitTop(spl, '|').map(s => s.trim());
  let first = segs.shift().replace(/^search\s+/i, '');
  if (!first && segs.length) throw new Error("Error in 'SearchParser': Generating commands are not supported in this simulator. Start with: index=zero_day_lab");
  const { fn, hasIndex } = compileSearch(first, 'search');
  const ctx = { kind: 'events', cols: null, chart: null, rows: events.filter(r => (hasIndex || r.index === 'zero_day_lab') && fn(r)).map(r => Object.assign({}, r)) };
  for (const s of segs) {
    if (!s) throw new Error("Error in 'SearchParser': Empty pipeline segment. A command is required after '|'.");
    const m = /^(\w+)\s*([\s\S]*)$/.exec(s), name = m ? m[1].toLowerCase() : s;
    if (!m || !CMD[name]) throw new Error("Error in '" + (m ? m[1] : s) + "' command: Unknown search command '" + (m ? m[1] : s) + "'.");
    CMD[name](m[2], ctx);
  }
  const cols = ctx.kind === 'events' ? null : (ctx.cols || lastCols(ctx));
  return { kind: ctx.kind, rows: ctx.rows, cols, chart: ctx.chart, fields: lastCols(ctx) };
}

root.Cryo = { run, toEvents, parseCSV, fmtTime, toNum, cmp, splitTop };
if (typeof module !== 'undefined') module.exports = root.Cryo;
})(typeof window !== 'undefined' ? window : globalThis);
