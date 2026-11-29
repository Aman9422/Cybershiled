/* ════════════════════════════════════════════════════════════════
   Command Centre — Unified Security Audit (NexGuard)
   Fuses headers, SSL, vuln scan, DNS, phishing & domain intel
   into one weighted score with recommendations.
   ════════════════════════════════════════════════════════════════ */

const AUDIT_SECTION_META = {
  headers: { title: '🛡️ Security Headers', weight: 25 },
  ssl: { title: '🔒 SSL/TLS Certificate', weight: 20 },
  vulnerabilities: { title: '🧪 Vulnerability Scan', weight: 20 },
  dns: { title: '🧭 DNS Posture', weight: 15 },
  phishing: { title: '🎣 Phishing Heuristics', weight: 10 },
  domain: { title: '🏷️ Domain Intelligence', weight: 10 },
};

function auditSectionBody(name, data) {
  if (name === 'headers') {
    const rows = data.results.map(h => `
      <div class="header-row">
        <div class="status-dot ${h.present ? 'present' : 'missing'}"></div>
        <div class="h-info"><div class="h-name">${h.header}</div><div class="h-desc">${h.description}</div></div>
        <span class="badge badge-${h.present ? 'green' : 'red'}">${h.present ? 'Present' : 'Missing'}</span>
      </div>`).join('');
    return `<div class="stat-grid" style="margin-top:10px">
        <div class="ip-item"><div class="ip-label">Grade</div><div class="ip-value">${data.grade} (${data.score}%)</div></div>
        <div class="ip-item"><div class="ip-label">Server</div><div class="ip-value">${escapeHtml(data.server)}</div></div>
      </div><div class="panel">${rows}</div>`;
  }
  if (name === 'ssl') {
    const rows = data.checks.map(c => `
      <div class="check-row">
        <span class="cr-icon">${c.status === 'pass' ? '✅' : c.status === 'warn' ? '⚠️' : '❌'}</span>
        <div class="cr-body"><div class="cr-name">${escapeHtml(c.name)}</div><div class="cr-detail">${escapeHtml(c.detail)}</div></div>
        <span class="badge badge-${c.status === 'pass' ? 'green' : c.status === 'warn' ? 'orange' : 'red'}">${c.status.toUpperCase()}</span>
      </div>`).join('');
    return `<div class="stat-grid" style="margin-top:10px">
        <div class="ip-item"><div class="ip-label">TLS Version</div><div class="ip-value">${data.tls_version}</div></div>
        <div class="ip-item"><div class="ip-label">Cipher</div><div class="ip-value" style="font-size:.78rem">${escapeHtml(data.cipher)}</div></div>
        <div class="ip-item"><div class="ip-label">Issuer</div><div class="ip-value" style="font-size:.78rem">${escapeHtml(data.certificate.issuer)}</div></div>
        <div class="ip-item"><div class="ip-label">Expires In</div><div class="ip-value">${data.certificate.days_remaining} days</div></div>
      </div><div class="panel">${rows}</div>`;
  }
  if (name === 'vulnerabilities') {
    const rows = data.checks.map(c => `
      <div class="check-row">
        <span class="cr-icon">${c.status === 'pass' ? '✅' : c.status === 'warn' ? '⚠️' : '❌'}</span>
        <div class="cr-body"><div class="cr-name">${escapeHtml(c.name)}</div><div class="cr-detail">${escapeHtml(c.detail)}</div></div>
        <span class="badge badge-${c.status === 'pass' ? 'green' : c.status === 'warn' ? 'orange' : 'red'}">${c.status.toUpperCase()}</span>
      </div>`).join('');
    return `<div class="panel" style="margin-top:10px">${rows}</div>`;
  }
  if (name === 'dns') {
    const recs = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'SOA']
      .map(t => `<div class="ip-item"><div class="ip-label">${t}</div><div class="ip-value" style="font-size:.8rem">${(data.records[t] || []).length} record(s)</div></div>`).join('');
    return `<div class="stat-grid" style="margin-top:10px">
        <div class="ip-item"><div class="ip-label">DNSSEC</div><div class="ip-value">${data.dnssec_validated ? '✅ Validated' : '❌ Not validated'}</div></div>
        <div class="ip-item"><div class="ip-label">SPF</div><div class="ip-value">${data.has_spf ? '✅ Present' : '❌ Missing'}</div></div>
        <div class="ip-item"><div class="ip-label">DMARC</div><div class="ip-value">${data.has_dmarc ? '✅ Present' : '❌ Missing'}</div></div>
        <div class="ip-item"><div class="ip-label">Records</div><div class="ip-value">${Object.values(data.records).reduce((n, r) => n + r.length, 0)}</div></div>
      </div>`;
  }
  if (name === 'phishing') {
    const rows = data.indicators.length
      ? data.indicators.map(i => `<div class="indicator-item"><span class="badge badge-${i.risk === 'High' || i.risk === 'Critical' ? 'red' : i.risk === 'Medium' ? 'orange' : 'blue'}">${i.risk}</span><div style="flex:1;font-size:.85rem">${escapeHtml(i.test)}</div><span style="font-family:var(--mono);font-size:.8rem;color:var(--text-3)">+${i.pts}</span></div>`).join('')
      : '<p style="color:var(--text-3);text-align:center;padding:14px">No phishing indicators ✅</p>';
    return `<div class="stat-grid" style="margin-top:10px">
        <div class="ip-item"><div class="ip-label">Verdict</div><div class="ip-value" style="font-size:.85rem">${escapeHtml(data.verdict)}</div></div>
        <div class="ip-item"><div class="ip-label">Risk Score</div><div class="ip-value">${data.risk_score}/100</div></div>
      </div><div class="panel panel-pad">${rows}</div>`;
  }
  if (name === 'domain') {
    const flags = data.risk_flags.length
      ? data.risk_flags.map(f => `<div class="indicator-item"><span class="badge badge-orange">Risk</span><div style="flex:1;font-size:.85rem">${escapeHtml(f)}</div></div>`).join('')
      : '<div class="indicator-item"><span class="badge badge-green">OK</span><div style="flex:1;font-size:.85rem">No risk flags</div></div>';
    return `<div class="stat-grid" style="margin-top:10px">
        <div class="ip-item"><div class="ip-label">Registrar</div><div class="ip-value" style="font-size:.8rem">${escapeHtml(data.registrar)}</div></div>
        <div class="ip-item"><div class="ip-label">Registered</div><div class="ip-value" style="font-size:.8rem">${data.registered ? new Date(data.registered).toLocaleDateString() : 'N/A'}</div></div>
        <div class="ip-item"><div class="ip-label">Expires</div><div class="ip-value" style="font-size:.8rem">${data.expires ? new Date(data.expires).toLocaleDateString() : 'N/A'}</div></div>
        <div class="ip-item"><div class="ip-label">Nameservers</div><div class="ip-value">${(data.nameservers || []).length}</div></div>
      </div>${flags}`;
  }
  return '';
}

async function runAudit() {
  const url = document.getElementById('audit-url').value.trim();
  if (!url) return showToast('⚠️ Enter a target URL');
  const btn = document.getElementById('btn-audit');
  btn.disabled = true; btn.textContent = '⏳ Auditing…';
  loading('audit-result', 'Running 6 check suites against the target…');
  try {
    const d = await apiPost('/api/security-audit', { url });
    const gc = d.grade.startsWith('A') ? 'A' : d.grade;

    let sectionsHtml = '';
    for (const [name, meta] of Object.entries(AUDIT_SECTION_META)) {
      const data = d.sections[name];
      const score = d.section_scores[name];
      const err = d.errors[name];
      sectionsHtml += `
        <div class="audit-section ${data ? 'open' : ''}" id="audit-sec-${name}">
          <div class="audit-section-head" onclick="document.getElementById('audit-sec-${name}').classList.toggle('open')">
            <h4>${meta.title}</h4>
            ${data ? `<span class="badge badge-${score >= 80 ? 'green' : score >= 55 ? 'orange' : 'red'}">${score}/100</span>` : `<span class="badge badge-gray">Failed</span>`}
            <span class="badge badge-gray">weight ${meta.weight}</span>
            <span class="chev">▾</span>
          </div>
          <div class="audit-section-body">
            ${data ? auditSectionBody(name, data) : `<div class="terminal" style="margin-top:10px"><span class="err">${escapeHtml(err || 'Check failed')}</span></div>`}
          </div>
        </div>`;
    }

    const recsHtml = d.recommendations.length
      ? `<ul class="rec-list">${d.recommendations.map(r => `<li><span class="rec-ico">▸</span><span>${escapeHtml(r)}</span></li>`).join('')}</ul>`
      : '<p style="color:var(--success);font-size:.9rem;padding:8px 0">🎉 No critical recommendations — this target is in great shape.</p>';

    document.getElementById('audit-result').innerHTML = `
      <div class="result-flex" style="margin-bottom:22px">
        <div class="result-side">
          <div class="grade-circle grade-${gc}">${d.grade}</div>
          <div style="font-size:.8rem;color:var(--text-3)">Composite Grade</div>
          <div style="font-size:1.5rem;font-weight:800;margin-top:6px">${d.composite_score}<span style="font-size:.9rem;color:var(--text-3)">/100</span></div>
        </div>
        <div class="result-main">
          <div class="stat-grid">
            <div class="ip-item"><div class="ip-label">Target</div><div class="ip-value" style="font-size:.8rem;word-break:break-all">${escapeHtml(d.target)}</div></div>
            <div class="ip-item"><div class="ip-label">Audited At</div><div class="ip-value" style="font-size:.8rem">${new Date(d.timestamp).toLocaleString()}</div></div>
            <div class="ip-item"><div class="ip-label">Suites Completed</div><div class="ip-value">${Object.keys(d.sections).length} / 6</div></div>
            <div class="ip-item"><div class="ip-label">Recommendations</div><div class="ip-value">${d.recommendations.length}</div></div>
          </div>
          <h4 class="sub-heading">🎯 Prioritised Recommendations</h4>
          ${recsHtml}
        </div>
      </div>
      <h4 class="sub-heading">Suite Breakdown <span style="color:var(--text-3);font-weight:400;font-size:.75rem">(click a section to expand/collapse)</span></h4>
      ${sectionsHtml}
      <div class="btn-group" style="margin-top:16px">
        <button class="btn btn-secondary btn-sm" onclick="window.print()">🖨️ Print Report</button>
        <button class="btn btn-secondary btn-sm" onclick="copyText(document.getElementById('audit-result').innerText)">📋 Copy Report Text</button>
      </div>`;
    loadRecentAudits();
  } catch (e) { errorBox(document.getElementById('audit-result'), e); }
  finally { btn.disabled = false; btn.textContent = '⭐ Run Full Audit'; }
}
