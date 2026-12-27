// Pure-logic unit tests for the findings workspace + exporters.
// Run: node web/js/__tests__/pure.test.mjs   (no deps, no DOM)
import assert from 'node:assert/strict';
import * as F from '../filters.js';
import * as E from '../exports.js';

let passed = 0;
const t = (name, fn) => { fn(); passed++; console.log('  ok  ' + name); };

const FS = [
  { id:1, title:'SQL injection in id param', host:'a.test', tool:'sqlmap', category:'sqli', severity:'CRITICAL', cvss:9.1, state:'REPORTED', proof:'CONFIRMED', kind:'VULNERABILITY', evidence:'boolean-based blind', evidence_sha256:'abc' },
  { id:2, title:'Reflected value', host:'a.test', tool:'nuclei', category:'xss', severity:'MEDIUM', cvss:5.0, state:'CANDIDATE', proof:'UNVERIFIED', kind:'VULNERABILITY', evidence:'reflected only' },
  { id:3, title:'SQL injection in id param', host:'a.test', tool:'sqlmap', category:'sqli', severity:'CRITICAL', cvss:9.1, state:'PROVEN', proof:'REPRODUCED', kind:'VULNERABILITY', evidence:'dup' },
  { id:4, title:'Open port 22', host:'a.test', tool:'nmap', category:'recon', severity:'INFO', cvss:0, state:'CANDIDATE', proof:'UNVERIFIED', kind:'OBSERVATION' },
];

t('splitObservations separates recon', () => {
  const { vulns, observations } = F.splitObservations(FS);
  assert.equal(vulns.length, 3);
  assert.equal(observations.length, 1);
  assert.equal(observations[0].id, 4);
});

t('applyFilters: confirmedOnly keeps only CONFIRMED', () => {
  const r = F.applyFilters(FS, { confirmedOnly:true });
  assert.deepEqual(r.map(f=>f.id), [1]);
});

t('applyFilters: severity facet', () => {
  const r = F.applyFilters(FS, { severity:['CRITICAL'] });
  assert.deepEqual(r.map(f=>f.id).sort(), [1,3]);
});

t('applyFilters: text query hits evidence + title', () => {
  assert.deepEqual(F.applyFilters(FS, { query:'blind' }).map(f=>f.id), [1]);
  assert.equal(F.applyFilters(FS, { query:'injection' }).length, 2);
});

t('applyFilters: tool + state combine (AND)', () => {
  const r = F.applyFilters(FS, { tool:['sqlmap'], state:['PROVEN'] });
  assert.deepEqual(r.map(f=>f.id), [3]);
});

t('sortFindings: severity desc then id', () => {
  const r = F.sortFindings(FS, 'severity', 'desc');
  assert.equal(r[0].severity, 'CRITICAL');
  assert.equal(r[r.length-1].severity, 'INFO');
});

t('sortFindings: proof asc puts UNVERIFIED before CONFIRMED', () => {
  const r = F.sortFindings(F.splitObservations(FS).vulns, 'proof', 'asc');
  assert.ok(F.PROOF_RANK[r[0].proof] <= F.PROOF_RANK[r[r.length-1].proof]);
});

t('groupDuplicates: identical titles on same host group', () => {
  const g = F.groupDuplicates(FS).find(x => x.items.length > 1);
  assert.ok(g, 'expected a duplicate group');
  assert.deepEqual(g.items.map(f=>f.id).sort(), [1,3]);
});

t('hash round-trips criteria', () => {
  const c = { ...F.DEFAULT_CRITERIA, severity:['HIGH','CRITICAL'], query:'sql', confirmedOnly:true, sort:'cvss', group:true };
  const h = F.encodeHash('findings', c);
  const { view, criteria } = F.parseHash('#' + h);
  assert.equal(view, 'findings');
  assert.deepEqual(criteria.severity, ['HIGH','CRITICAL']);
  assert.equal(criteria.query, 'sql');
  assert.equal(criteria.confirmedOnly, true);
  assert.equal(criteria.sort, 'cvss');
  assert.equal(criteria.group, true);
});

t('toggleIn adds then removes', () => {
  assert.deepEqual(F.toggleIn([], 'x'), ['x']);
  assert.deepEqual(F.toggleIn(['x'], 'x'), []);
});

t('toCSV escapes commas/quotes and has header', () => {
  const csv = E.toCSV([{ id:1, title:'a,b "c"', host:'h', tool:'t', category:'c', severity:'HIGH', cvss:7, state:'S', proof:'P', kind:'K', novel:false, evidence_sha256:'x' }]);
  const lines = csv.split('\n');
  assert.ok(lines[0].startsWith('id,title,host'));
  assert.ok(lines[1].includes('"a,b ""c"""'));
});

t('toJSON parses back to equal data', () => {
  assert.deepEqual(JSON.parse(E.toJSON(FS)), FS);
});

t('toSARIF is valid 2.1.0 with one result per finding', () => {
  const s = JSON.parse(E.toSARIF(F.splitObservations(FS).vulns));
  assert.equal(s.version, '2.1.0');
  assert.equal(s.runs[0].tool.driver.name, 'NanoStrike');
  assert.equal(s.runs[0].results.length, 3);
  assert.equal(s.runs[0].results[0].level, 'error'); // CRITICAL -> error
});

t('toMarkdown includes a summary table and per-finding sections', () => {
  const md = E.toMarkdown(F.splitObservations(FS).vulns, { target:'a.test' });
  assert.ok(md.includes('| # | Severity |'));
  assert.ok(md.includes('## #1 — SQL injection'));
  assert.ok(md.includes('Evidence SHA-256'));
});

console.log(`\n${passed} pure-logic assertions passed.`);
