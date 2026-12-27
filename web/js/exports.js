// Pure finding exporters: JSON, CSV, Markdown bundle, and SARIF 2.1.0.
// Formatters are pure (unit-tested under Node); `download` touches the DOM.
"use strict";

export function toJSON(findings) {
  return JSON.stringify(findings || [], null, 2);
}

function csvCell(v) {
  const s = v == null ? '' : String(v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function toCSV(findings) {
  const cols = ['id','title','host','tool','category','severity','cvss','state','proof','kind','novel','evidence_sha256'];
  const head = cols.join(',');
  const rows = (findings || []).map(f => cols.map(c => csvCell(f[c])).join(','));
  return [head, ...rows].join('\n');
}

export function toMarkdown(findings, meta) {
  const m = meta || {};
  const lines = [];
  lines.push(`# NanoStrike findings — ${m.target || 'engagement'}`);
  lines.push('');
  lines.push(`Generated ${new Date().toISOString()}. ${(findings||[]).length} finding(s).`);
  lines.push('');
  lines.push('| # | Severity | Proof | CVSS | Category | Host | Title |');
  lines.push('|---|----------|-------|------|----------|------|-------|');
  for (const f of findings || []) {
    lines.push(`| ${f.id} | ${f.severity} | ${f.proof||'-'} | ${(f.cvss||0).toFixed ? f.cvss.toFixed(1) : f.cvss} | ${f.category} | ${f.host} | ${(f.title||'').replace(/\|/g,'\\|')} |`);
  }
  lines.push('');
  for (const f of findings || []) {
    lines.push(`## #${f.id} — ${f.title}`);
    lines.push('');
    lines.push(`- Severity: ${f.severity} (CVSS ${f.cvss})`);
    lines.push(`- Proof: ${f.proof || '-'}${f.gate_reason ? ` — ${f.gate_reason}` : ''}`);
    lines.push(`- Host: ${f.host} · Tool: ${f.tool} · Category: ${f.category}`);
    if (f.evidence_sha256) lines.push(`- Evidence SHA-256: \`${f.evidence_sha256}\``);
    lines.push('');
    if (f.evidence) { lines.push('```'); lines.push(f.evidence); lines.push('```'); lines.push(''); }
  }
  return lines.join('\n');
}

const SARIF_LEVEL = { CRITICAL:'error', HIGH:'error', MEDIUM:'warning', LOW:'note', INFO:'none' };

export function toSARIF(findings) {
  const results = (findings || []).map(f => ({
    ruleId: (f.category || 'finding').toLowerCase(),
    level: SARIF_LEVEL[f.severity] || 'warning',
    message: { text: `${f.title} (proof: ${f.proof || 'unverified'})` },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: f.host || 'unknown' },
      },
    }],
    properties: {
      severity: f.severity, cvss: f.cvss, proof: f.proof,
      kind: f.kind, tool: f.tool, sha256: f.evidence_sha256 || null,
    },
  }));
  const rules = [...new Set((findings || []).map(f => (f.category || 'finding').toLowerCase()))]
    .map(id => ({ id, name: id }));
  return JSON.stringify({
    version: '2.1.0',
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    runs: [{
      tool: { driver: { name: 'NanoStrike', informationUri: 'https://github.com/dhyabi2/nanostrike', rules } },
      results,
    }],
  }, null, 2);
}

/** Browser-only: trigger a file download of `text`. */
export function download(filename, text, mime) {
  const blob = new Blob([text], { type: mime || 'text/plain' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click();
  setTimeout(() => { document.body.removeChild(a); URL.revokeObjectURL(url); }, 100);
}
