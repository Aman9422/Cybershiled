/* ════════════════════════════════════════════════════════════════
   Network Defence tools
   Port Scanner (CS) · DNS Lookup (NG) · SSL/TLS Analyzer (NG)
   Subdomain Enumeration (NG) · IP Lookup (CS)
   ════════════════════════════════════════════════════════════════ */

async function portScan() {
  const target = document.getElementById('scan-target').value.trim();
  if (!target) return showToast('⚠️ Enter a target host');
  const btn = document.getElementById('btn-scan');
  btn.disabled = true; btn.textContent = '⏳ Scanning…';
  loading('scan-result', 'Scanning 27 ports…');
  try {
    const d = await apiPost('/api/port-scan', { target });
    let tableRows = '';
    if (d.open_ports.length === 0) {
      tableRows = '<tr><td colspan="4" style="text-align:center;color:var(--text-3);padding:24px">No open ports found</td></tr>';
    } else {
      d.open_ports.forEach(p => {
        tableRows += `<tr>
          <td><span class="badge badge-green">OPEN</span></td>
          <td style="font-family:var(--mono);color:var(--primary);font-weight:600">${p.port}</td>
          <td>${p.service}</td>
          <td style="font-family:var(--mono);font-size:.75rem;color:var(--text-3)">${escapeHtml(p.banner || '—')}</td>
        </tr>`;
      });
    }
    document.getElementById('scan-result').innerHTML = `
      <div class="stat-grid" style="grid-template-columns:repeat(auto-fit,minmax(150px,1fr))">
        <div class="ip-item"><div class="ip-label">Target</div><div class="ip-value">${escapeHtml(d.target)}</div></div>
        <div class="ip-item"><div class="ip-label">IP Address</div><div class="ip-value" style="font-family:var(--mono)">${d.ip}</div></div>
        <div class="ip-item"><div class="ip-label">Open Ports</div><div class="ip-value" style="color:${d.open_count > 0 ? 'var(--warn)' : 'var(--success)'}">${d.open_count} / ${d.total_scanned}</div></div>
      </div>
      <table class="scan-table">
        <thead><tr><th>Status</th><th>Port</th><th>Service</th><th>Banner</th></tr></thead>
        <tbody>${tableRows}</tbody>
      </table>`;
  } catch (e) { errorBox(document.getElementById('scan-result'), e); }
  finally { btn.disabled = false; btn.textContent = '🔍 Start Scan'; }
}

async function dnsLookup() {
  const domain = document.getElementById('dns-domain').value.trim();
  if (!domain) return showToast('⚠️ Enter a domain name');
  loading('dns-result', 'Querying DNS records…');
  try {
    const d = await apiPost('/api/dns-lookup', { domain });
    const typeOrder = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'SOA', 'CNAME'];
    let rows = '';
    for (const t of typeOrder) {
      const recs = d.records[t] || [];
      if (recs.length === 0) continue;
      for (const r of recs) {
        rows += `<tr>
          <td><span class="badge badge-purple">${t}</span></td>
          <td class="mono">${escapeHtml(r.value)}</td>
          <td style="color:var(--text-3);white-space:nowrap">${r.ttl != null ? r.ttl + 's' : '—'}</td>
        </tr>`;
      }
    }
    if (!rows) rows = '<tr><td colspan="3" style="text-align:center;color:var(--text-3);padding:20px">No records returned</td></tr>';

    const posture = `
      <div class="stat-grid" style="grid-template-columns:repeat(auto-fit,minmax(150px,1fr))">
        <div class="ip-item"><div class="ip-label">DNSSEC</div><div class="ip-value">${d.dnssec_validated ? '<span class="badge badge-green">Validated</span>' : '<span class="badge badge-red">Not validated</span>'}</div></div>
        <div class="ip-item"><div class="ip-label">SPF</div><div class="ip-value">${d.has_spf ? '<span class="badge badge-green">Present</span>' : '<span class="badge badge-red">Missing</span>'}</div></div>
        <div class="ip-item"><div class="ip-label">DMARC</div><div class="ip-value">${d.has_dmarc ? '<span class="badge badge-green">Present</span>' : '<span class="badge badge-red">Missing</span>'}</div></div>
      </div>`;

    const warnings = d.warnings && d.warnings.length
      ? `<div style="margin-top:14px">${d.warnings.map(w => `<div class="indicator-item"><span class="badge badge-orange">Note</span><div style="flex:1;font-size:.85rem">${escapeHtml(w)}</div></div>`).join('')}</div>`
      : '';

    document.getElementById('dns-result').innerHTML = `
      <h4 class="sub-heading">Email &amp; DNS Security Posture</h4>
      ${posture}
      <h4 class="sub-heading">Records for ${escapeHtml(d.domain)}</h4>
      <table class="dns-table">
        <thead><tr><th>Type</th><th>Value</th><th>TTL</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>${warnings}`;
  } catch (e) { errorBox(document.getElementById('dns-result'), e); }
}

async function sslAnalyze() {
  const host = document.getElementById('ssl-host').value.trim();
  if (!host) return showToast('⚠️ Enter a host');
  const port = parseInt(document.getElementById('ssl-port').value) || 443;
  loading('ssl-result', 'Connecting to TLS endpoint…');
  try {
    const d = await apiPost('/api/ssl-analyze', { host, port });
    const c = d.certificate;
    const statusIcon = s => s === 'pass' ? '✅' : s === 'warn' ? '⚠️' : '❌';
    const checksHtml = d.checks.map(ch => `
      <div class="check-row">
        <span class="cr-icon">${statusIcon(ch.status)}</span>
        <div class="cr-body">
          <div class="cr-name">${escapeHtml(ch.name)}</div>
          <div class="cr-detail">${escapeHtml(ch.detail)}</div>
        </div>
        <span class="badge badge-${ch.status === 'pass' ? 'green' : ch.status === 'warn' ? 'orange' : 'red'}">${ch.status.toUpperCase()}</span>
      </div>`).join('');

    document.getElementById('ssl-result').innerHTML = `
      <div class="result-flex">
        <div class="result-side">
          ${scoreRing(d.score, 'TLS Score', scoreColor(d.score))}
          <div style="font-size:.8rem;color:var(--text-3)">${d.tls_version} · ${escapeHtml(d.cipher)}</div>
        </div>
        <div class="result-main">
          <div class="stat-grid">
            <div class="ip-item"><div class="ip-label">Subject</div><div class="ip-value" style="font-size:.8rem">${escapeHtml(c.subject)}</div></div>
            <div class="ip-item"><div class="ip-label">Issuer</div><div class="ip-value" style="font-size:.8rem">${escapeHtml(c.issuer)}</div></div>
            <div class="ip-item"><div class="ip-label">Valid From</div><div class="ip-value" style="font-size:.8rem">${escapeHtml(c.not_before)}</div></div>
            <div class="ip-item"><div class="ip-label">Expires</div><div class="ip-value" style="font-size:.8rem;color:${c.expired ? 'var(--danger)' : 'var(--text)'}">${escapeHtml(c.not_after)} (${c.days_remaining}d)</div></div>
            <div class="ip-item" style="grid-column:span 2"><div class="ip-label">SAN Entries (${c.sans.length})</div><div class="ip-value" style="font-family:var(--mono);font-size:.78rem;font-weight:400">${c.sans.map(escapeHtml).join(', ') || '—'}</div></div>
          </div>
          <h4 class="sub-heading">Certificate Checks</h4>
          <div class="panel">${checksHtml}</div>
        </div>
      </div>`;
  } catch (e) { errorBox(document.getElementById('ssl-result'), e); }
}

async function subdomainEnum() {
  const domain = document.getElementById('sub-domain').value.trim();
  if (!domain) return showToast('⚠️ Enter a domain name');
  loading('sub-result', 'Querying Certificate Transparency logs…');
  try {
    const d = await apiPost('/api/subdomain-enum', { domain });
    const chips = d.subdomains.length
      ? d.subdomains.map(s => `<span class="ioc-chip" onclick="copyText('${escapeHtml(s)}')">${escapeHtml(s)}</span>`).join('')
      : '<div class="empty-note">No subdomains found in CT logs.</div>';
    document.getElementById('sub-result').innerHTML = `
      <div class="stat-grid" style="grid-template-columns:repeat(auto-fit,minmax(150px,1fr))">
        <div class="ip-item"><div class="ip-label">Domain</div><div class="ip-value">${escapeHtml(d.domain)}</div></div>
        <div class="ip-item"><div class="ip-label">Subdomains Found</div><div class="ip-value">${d.count}</div></div>
        <div class="ip-item"><div class="ip-label">Source</div><div class="ip-value" style="font-size:.8rem">${escapeHtml(d.source)}</div></div>
      </div>
      <h4 class="sub-heading">Discovered Subdomains <span style="color:var(--text-3);font-weight:400;font-size:.75rem">(click to copy)</span></h4>
      <div class="ioc-chips">${chips}</div>`;
  } catch (e) { errorBox(document.getElementById('sub-result'), e); }
}

async function ipLookup() {
  const ip = document.getElementById('ip-input').value.trim();
  if (!ip) return showToast('⚠️ Enter an IP address');
  loading('ip-result', 'Looking up IP…');
  try {
    const d = await apiPost('/api/ip-lookup', { ip });
    const flag = v => v ? '⚠️ Yes' : '✅ No';
    const fields = [
      ['IP Address', d.query],
      ['Country', `${d.country} (${d.countryCode})`],
      ['Region', `${d.regionName} (${d.region})`],
      ['City', d.city],
      ['ZIP Code', d.zip],
      ['Latitude', d.lat],
      ['Longitude', d.lon],
      ['Timezone', d.timezone],
      ['ISP', d.isp],
      ['Organization', d.org],
      ['AS Number', d.as],
      ['Mobile', flag(d.mobile)],
      ['Proxy/VPN', flag(d.proxy)],
      ['Hosting/DC', flag(d.hosting)],
    ];
    let html = '';
    fields.forEach(([label, value]) => {
      html += `<div class="ip-item"><div class="ip-label">${label}</div><div class="ip-value">${escapeHtml(String(value ?? 'N/A'))}</div></div>`;
    });
    document.getElementById('ip-result').innerHTML = `
      <div class="ip-grid">${html}</div>
      <div style="margin-top:16px;text-align:center">
        <a href="https://www.google.com/maps?q=${d.lat},${d.lon}" target="_blank" rel="noopener" class="btn btn-secondary btn-sm">🗺️ View on Google Maps</a>
      </div>`;
  } catch (e) { errorBox(document.getElementById('ip-result'), e); }
}
