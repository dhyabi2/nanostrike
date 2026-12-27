// Pure findings-workspace logic: filter, sort, group, and URL-hash state.
// No DOM access — unit-tested under Node (see js/__tests__/pure.test.mjs).
"use strict";

export const SEV_RANK = { CRITICAL:4, HIGH:3, MEDIUM:2, LOW:1, INFO:0 };
export const PROOF_RANK = { CONFIRMED:4, REPRODUCED:3, EVIDENCE_GATED:2, UNVERIFIED:1, REFUTED:0 };

export const DEFAULT_CRITERIA = {
  severity: [], state: [], category: [], tool: [], host: [],
  confirmedOnly: false, query: '', sort: 'severity', dir: 'desc', group: false,
};

/** Split recon/discovery observations out from real vulnerability findings. */
export function splitObservations(findings) {
  const vulns = [], observations = [];
  for (const f of findings || []) {
    if ((f.kind || 'VULNERABILITY') === 'OBSERVATION') observations.push(f);
    else vulns.push(f);
  }
  return { vulns, observations };
}

/** Facet value lists for building filter chips, derived from the data. */
export function facets(findings) {
  const uniq = k => [...new Set((findings || []).map(f => f[k]).filter(Boolean))].sort();
  return {
    severity: ['CRITICAL','HIGH','MEDIUM','LOW','INFO'],
    state: uniq('state'),
    category: uniq('category'),
    tool: uniq('tool'),
    host: uniq('host'),
  };
}

function has(list, v) { return !list || list.length === 0 || list.includes(v); }

/** Apply a criteria object to a findings array (pure). */
export function applyFilters(findings, c) {
  const cr = { ...DEFAULT_CRITERIA, ...(c || {}) };
  const q = (cr.query || '').trim().toLowerCase();
  return (findings || []).filter(f => {
    if (cr.confirmedOnly && f.proof !== 'CONFIRMED') return false;
    if (!has(cr.severity, f.severity)) return false;
    if (!has(cr.state, f.state)) return false;
    if (!has(cr.category, f.category)) return false;
    if (!has(cr.tool, f.tool)) return false;
    if (!has(cr.host, f.host)) return false;
    if (q) {
      const hay = `${f.title} ${f.evidence||''} ${f.host} ${f.tool} ${f.category} ${f.gate_reason||''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

/** Sort a findings array by a criteria sort key + direction (pure, stable-ish). */
export function sortFindings(arr, sort, dir) {
  const mul = dir === 'asc' ? 1 : -1;
  const key = f => {
    switch (sort) {
      case 'cvss': return f.cvss || 0;
      case 'severity': return SEV_RANK[f.severity] ?? -1;
      case 'proof': return PROOF_RANK[f.proof] ?? -1;
      case 'id': return f.id || 0;
      case 'host': return f.host || '';
      case 'tool': return f.tool || '';
      case 'state': return f.state || '';
      default: return SEV_RANK[f.severity] ?? -1;
    }
  };
  return [...(arr || [])].sort((a, b) => {
    const ka = key(a), kb = key(b);
    if (ka < kb) return -1 * mul;
    if (ka > kb) return 1 * mul;
    return (a.id - b.id); // tie-break by id (stable order)
  });
}

/** Group near-duplicate findings by (host, category, normalized title). */
export function groupDuplicates(arr) {
  const map = new Map();
  for (const f of arr || []) {
    const norm = (f.title || '').toLowerCase().replace(/[0-9]+/g, '#').replace(/\s+/g, ' ').trim();
    const k = `${f.host}|${f.category}|${norm}`;
    if (!map.has(k)) map.set(k, []);
    map.get(k).push(f);
  }
  return [...map.entries()].map(([key, items]) => ({ key, items }));
}

// ---- URL-hash shareable view state ----------------------------------------
// Encodes criteria into a `#workspace?sev=HIGH,CRITICAL&q=sql&...` style hash.

export function encodeHash(view, c) {
  const cr = { ...DEFAULT_CRITERIA, ...(c || {}) };
  const p = new URLSearchParams();
  const addList = (k, v) => { if (v && v.length) p.set(k, v.join(',')); };
  addList('sev', cr.severity);
  addList('state', cr.state);
  addList('cat', cr.category);
  addList('tool', cr.tool);
  addList('host', cr.host);
  if (cr.confirmedOnly) p.set('confirmed', '1');
  if (cr.query) p.set('q', cr.query);
  if (cr.sort && cr.sort !== 'severity') p.set('sort', cr.sort);
  if (cr.dir && cr.dir !== 'desc') p.set('dir', cr.dir);
  if (cr.group) p.set('group', '1');
  const qs = p.toString();
  return qs ? `${view}?${qs}` : view;
}

export function parseHash(hash) {
  const raw = (hash || '').replace(/^#/, '');
  const qi = raw.indexOf('?');
  const view = qi >= 0 ? raw.slice(0, qi) : raw;
  const c = { ...DEFAULT_CRITERIA };
  if (qi >= 0) {
    const p = new URLSearchParams(raw.slice(qi + 1));
    const getList = k => (p.get(k) ? p.get(k).split(',').filter(Boolean) : []);
    c.severity = getList('sev');
    c.state = getList('state');
    c.category = getList('cat');
    c.tool = getList('tool');
    c.host = getList('host');
    c.confirmedOnly = p.get('confirmed') === '1';
    c.query = p.get('q') || '';
    if (p.get('sort')) c.sort = p.get('sort');
    if (p.get('dir')) c.dir = p.get('dir');
    c.group = p.get('group') === '1';
  }
  return { view, criteria: c };
}

/** Toggle a value in a facet list (immutably), returning a new list. */
export function toggleIn(list, v) {
  const s = new Set(list || []);
  if (s.has(v)) s.delete(v); else s.add(v);
  return [...s];
}
