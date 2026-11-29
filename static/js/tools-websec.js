/* ════════════════════════════════════════════════════════════════
   Web Security & Threat Intelligence tools
   Security Headers (CS) · Phishing Detector (CS)
   Vulnerability Scanner (NG) · Domain Intelligence (NG) · IOC Analyzer (NG)
   ════════════════════════════════════════════════════════════════ */

async function checkHeaders() {
  const url = document.getElementById('headers-url').value.trim();
  if (!url) return showToast('⚠️ Enter a URL');
  loading('headers-result', 'Fetching response headers…');
  try {
    const d = await apiPost('/api/security-headers', { url });
    const gc = d.grade.startsWith('A') ? 'A' : d.grade;
    let headersHtml = '';
    d.results.forEach(h => {
      headersHtml += `<div class="header-row">
        <div class="status-dot ${h.present ? 'present' : 'missing'}"></div>
        <div class="h-info">
          <div class="h-name">${h.header}</div>
          <div class="h-desc">${h.description}</div>
        </div>
        <span class="badge badge-${h.present ? 'green' : 'red'}">${h.present ? 'Present' : 'Missing'}</span>
        <span class="badge badge-${h.severity === 'high' ? 'red' : h.severity === 'medium' ? 'orange' : 'blue'}">${h.severity}</span>
        ${h.present ? `<span class="h-val">${escapeHtml(h.value)}</span>` : ''}
      </div>`;
    });
    document.getElementById('headers-result').innerHTML = `
      <div class="result-flex" style="margin-bottom:20px">
        <div class="result-side">
          <div class="grade-circle grade-${gc}">${d.grade}</div>
          <div style="font-size:.8rem;color:var(--text-3)">Security Grade</div>
          <div style="font-size:1.4rem;font-weight:750;margin-top:6px">${d.score}%</div>
        </div>
        <div class="result-main">
          <div class="stat-grid">
            <div class="ip-item"><div class="ip-label">URL</div><div class="ip-value" style="font-size:.78rem;word-break:break-all">${escapeHtml(d.url)}</div></div>
            <div class="ip-item"><div class="ip-label">Status</div><div class="ip-value">${d.status_code}</div></div>
            <div class="ip-item"><div class="ip-label">Server</div><div class="ip-value">${escapeHtml(d.server)}</div></div>
            <div class="ip-item"><div class="ip-label">X-Powered-By</div><div class="ip-value">${escapeHtml(d.powered_by)}</div></div>
          </div>
        </div>
      </div>
      <div class="panel">${headersHtml}</div>`;
  } catch (e) { errorBox(document.getElementById('headers-result'), e); }
}

async function checkPhishing() {
  const url = document.getElementById('phish-url').value.trim();
  if (!url) return showToast('⚠️ Enter a URL to analyze');
  loading('phish-result', 'Analyzing URL heuristics…');
  try {
    const d = await apiPost('/api/phishing-check', { url });
    let indHtml = '';
    if (d.indicators.length === 0) {
      indHtml = '<p style="color:var(--text-3);text-align:center;padding:16px">No suspicious indicators found ✅</p>';
    } else {
      d.indicators.forEach(i => {
        const bc = i.risk === 'Critical' || i.risk === 'High' ? 'red' : i.risk === 'Medium' ? 'orange' : 'blue';
        indHtml += `<div class="indicator-item">
          <span class="badge badge-${bc}">${i.risk}</span>
          <div style="flex:1;font-size:.85rem">${escapeHtml(i.test)}</div>
          <span style="font-family:var(--mono);font-size:.8rem;color:var(--text-3)">+${i.pts}</span>
        </div>`;
      });
    }
    document.getElementById('phish-result').innerHTML = `
      <div class="result-flex">
        <div class="result-side">
          ${scoreRing(d.risk_score, 'Risk', d.verdict_color)}
          <div style="font-weight:700;font-size:.88rem;color:${d.verdict_color}">${d.verdict}</div>
          <div style="margin-top:8px;font-size:.75rem;color:var(--text-3)">Domain: ${escapeHtml(d.domain)}</div>
        </div>
        <div class="result-main">
          <h4 class="sub-heading">⚠️ Indicators Found (${d.indicators.length})</h4>
          <div class="panel panel-pad">${indHtml}</div>
        </div>
      </div>`;
  } catch (e) { errorBox(document.getElementById('phish-result'), e); }
}

async function vulnScan() {
  const url = document.getElementById('vuln-url').value.trim();
  if (!url) return showToast('⚠️ Enter a URL');
  loading('vuln-result', 'Running 11 passive checks…');
  try {
    const d = await apiPost('/api/vuln-scan', { url });
    const statusIcon = s => s === 'pass' ? '✅' : s === 'warn' ? '⚠️' : '❌';
    const checksHtml = d.checks.map(c => `
      <div class="check-row">
        <span class="cr-icon">${statusIcon(c.status)}</span>
        <div class="cr-body">
          <div class="cr-name">${escapeHtml(c.name)}</div>
          <div class="cr-detail">${escapeHtml(c.detail)}</div>
        </div>
        <span class="badge badge-${c.severity === 'critical' ? 'red' : c.severity === 'high' ? 'orange' : c.severity === 'medium' ? 'blue' : 'gray'}">${c.severity}</span>
        <span class="badge badge-${c.status === 'pass' ? 'green' : c.status === 'warn' ? 'orange' : 'red'}">${c.status.toUpperCase()}</span>
      </div>`).join('');

    document.getElementById('vuln-result').innerHTML = `
      <div class="result-flex">
        <div class="result-side">
          ${scoreRing(d.score, 'Score', scoreColor(d.score))}
          <div style="font-size:.8rem;color:var(--text-3)">Grade ${d.grade} · ${d.findings} finding(s)</div>
        </div>
        <div class="result-main">
          <div class="stat-grid">
            <div class="ip-item"><div class="ip-label">URL</div><div class="ip-value" style="font-size:.78rem;word-break:break-all">${escapeHtml(d.url)}</div></div>
            <div class="ip-item"><div class="ip-label">Status</div><div class="ip-value">${d.status_code}</div></div>
          </div>
          <h4 class="sub-heading">Findings (${d.checks.length} checks)</h4>
          <div class="panel">${checksHtml}</div>
        </div>
      </div>`;
  } catch (e) { errorBox(document.getElementById('vuln-result'), e); }
}

async function domainIntel() {
  const domain = document.getElementById('domain-input').value.trim();
  if (!domain) return showToast('⚠️ Enter a domain name');
  loading('domain-result', 'Querying RDAP…');
  try {
    const d = await apiPost('/api/domain-intel', { domain });
    const fmtDate = v => v ? new Date(v).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : 'N/A';
    const fields = [
      ['Domain', d.domain],
      ['Registrar', d.registrar],
      ['Registered', fmtDate(d.registered)],
      ['Expires', fmtDate(d.expires)],
      ['Last Updated', fmtDate(d.updated)],
      ['Status', (d.status || []).join(', ') || 'N/A'],
    ];
    let html = '';
    fields.forEach(([label, value]) => {
      html += `<div class="ip-item"><div class="ip-label">${label}</div><div class="ip-value" style="font-size:.85rem">${escapeHtml(String(value))}</div></div>`;
    });
    const ns = (d.nameservers || []).length
      ? `<h4 class="sub-heading">Nameservers</h4><div class="ioc-chips">${d.nameservers.map(n => `<span class="ioc-chip">${escapeHtml(n)}</span>`).join('')}</div>`
      : '';
    const flags = d.risk_flags && d.risk_flags.length
      ? `<h4 class="sub-heading">⚠️ Risk Flags</h4>${d.risk_flags.map(f => `<div class="indicator-item"><span class="badge badge-orange">Risk</span><div style="flex:1;font-size:.85rem">${escapeHtml(f)}</div></div>`).join('')}`
      : `<div class="indicator-item"><span class="badge badge-green">OK</span><div style="flex:1;font-size:.85rem">No domain risk flags detected</div></div>`;
    document.getElementById('domain-result').innerHTML = `
      <div class="ip-grid">${html}</div>
      ${ns}
      <h4 class="sub-heading">Risk Assessment</h4>
      ${flags}`;
  } catch (e) { errorBox(document.getElementById('domain-result'), e); }
}

async function iocAnalyze() {
  const text = document.getElementById('ioc-input').value;
  if (!text.trim()) return showToast('⚠️ Paste some text first');
  loading('ioc-result', 'Extracting indicators…');
  try {
    const d = await apiPost('/api/ioc-analyzer', { text });
    const group = (title, icon, items) => items.length ? `
      <div class="ioc-group">
        <h4>${icon} ${title} <span class="badge badge-gray">${items.length}</span></h4>
        <div class="ioc-chips">${items.map(i => `<span class="ioc-chip" onclick="copyText('${escapeHtml(i).replace(/'/g, '&#39;')}')">${escapeHtml(i)}</span>`).join('')}</div>
      </div>` : '';

    let indHtml = '';
    if (d.indicators.length === 0) {
      indHtml = '<p style="color:var(--text-3);text-align:center;padding:16px">No suspicious indicators found ✅</p>';
    } else {
      d.indicators.forEach(i => {
        const bc = i.risk === 'High' ? 'red' : i.risk === 'Medium' ? 'orange' : 'blue';
        indHtml += `<div class="indicator-item">
          <span class="badge badge-${bc}">${i.risk}</span>
          <div style="flex:1;font-size:.85rem">${escapeHtml(i.test)}</div>
          <span style="font-family:var(--mono);font-size:.8rem;color:var(--text-3)">+${i.pts}</span>
        </div>`;
      });
    }

    document.getElementById('ioc-result').innerHTML = `
      <div class="result-flex">
        <div class="result-side">
          ${scoreRing(d.risk_score, 'Risk', scoreColor(100 - d.risk_score))}
          <div style="font-weight:700;font-size:.88rem">${d.verdict}</div>
          <div style="margin-top:8px;font-size:.75rem;color:var(--text-3)">Text entropy: ${d.entropy} bits/char</div>
        </div>
        <div class="result-main">
          <h4 class="sub-heading">Extracted IOCs <span style="color:var(--text-3);font-weight:400;font-size:.75rem">(click to copy)</span></h4>
          ${group('IP Addresses', '🌐', d.iocs.ip_addresses)}
          ${group('URLs', '🔗', d.iocs.urls)}
          ${group('Domains', '🏷️', d.iocs.domains)}
          ${group('Email Addresses', '✉️', d.iocs.emails)}
          ${group('Hash Values', '🧮', d.iocs.hashes)}
          ${group('Base64 Blobs', '📦', d.iocs.base64_blobs)}
          <h4 class="sub-heading">Indicators (${d.indicators.length})</h4>
          <div class="panel panel-pad">${indHtml}</div>
        </div>
      </div>`;
  } catch (e) { errorBox(document.getElementById('ioc-result'), e); }
}
