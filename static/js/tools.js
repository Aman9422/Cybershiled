/* ════════════════════════════════════════════════════════════════════
   Bastion — tool runners
   Each function calls one API and renders a clean data panel.
   ════════════════════════════════════════════════════════════════════ */

function toggleKeyField() {
  const m = document.getElementById('enc-method').value;
  document.getElementById('enc-key-field').style.display = ['caesar', 'xor'].includes(m) ? '' : 'none';
}

async function runPassword() {
  const pwd = document.getElementById('pwd-input').value;
  if (!pwd) return showToast('Enter a password');
  const out = document.getElementById('pwd-out');
  loading(out, 'Analyzing…');
  try {
    const d = await apiPost('/api/password-analyze', { password: pwd });
    const pct = Math.round((d.score / d.max_score) * 100);
    const checks = [
      ['min_length_8', '≥ 8 characters'],
      ['min_length_12', '≥ 12 characters'],
      ['min_length_16', '≥ 16 characters'],
      ['has_uppercase', 'Uppercase'],
      ['has_lowercase', 'Lowercase'],
      ['has_digit', 'Digit'],
      ['has_special', 'Special character'],
      ['no_common', 'Not common'],
      ['no_repeating', 'No repeats (3+)'],
      ['no_sequential', 'No sequences'],
    ];
    const ch = checks.map(([k, label]) => {
      const ok = d.checks[k];
      return `<tr><td style="width:56%">${escapeHtml(label)}</td><td style="text-align:right"><span class="badge-pill ${ok ? 'badge-pass' : 'badge-fail'}">${ok ? 'pass' : 'fail'}</span></td></tr>`;
    }).join('');
    out.innerHTML = `
      <table style="margin-bottom:18px">
        <tr><td style="width:40%">Strength</td><td style="font-weight:700;color:var(--primary)">${escapeHtml(d.strength)}</td></tr>
        <tr><td>Score</td><td>${pct} / 100</td></tr>
        <tr><td>Entropy</td><td class="mono">${d.entropy} bits</td></tr>
        <tr><td>Length</td><td class="mono">${d.length} characters</td></tr>
        <tr><td>Estimated crack time</td><td class="mono" style="color:${d.crack_time === 'Instantly' ? 'var(--danger)' : 'inherit'}">${escapeHtml(d.crack_time)}</td></tr>
        <tr><td>Breach exposure</td><td class="mono" style="color:${d.breached ? 'var(--danger)' : 'var(--success)'}">${d.breached ? 'BREACHED — ' + d.breach_count.toLocaleString() + ' times' : 'Not found in known breaches'}</td></tr>
      </table>
      <h4 style="font-size:12px;margin:18px 0 8px;color:var(--text-faint);text-transform:uppercase;letter-spacing:0.8px">Security checks</h4>
      <table style="margin-top:6px">${ch}</table>`;
  } catch (e) { fail(out, e); }
}

async function runGenerator() {
  const out = document.getElementById('gen-out');
  loading(out, 'Generating…');
  try {
    const d = await apiPost('/api/password-generate', {
      length: parseInt(document.getElementById('gen-length').value),
      use_upper: document.getElementById('gen-upper').checked,
      use_lower: document.getElementById('gen-lower').checked,
      use_digits: document.getElementById('gen-digits').checked,
      use_special: document.getElementById('gen-special').checked,
      exclude_ambiguous: document.getElementById('gen-ambiguous').checked,
    });
    out.innerHTML = `
      <div class="terminal" style="font-size:15px;letter-spacing:1px;max-height:none">${escapeHtml(d.password)}</div>
      <div style="margin-top:14px">
        <button class="btn" style="padding:6px 16px;font-size:12.5px" onclick="copyText(document.querySelector('#gen-out .terminal').textContent)">Copy</button>
      </div>`;
  } catch (e) { fail(out, e); }
}

async function runHash() {
  const text = document.getElementById('hash-input').value;
  if (!text) return showToast('Enter text');
  const out = document.getElementById('hash-out');
  loading(out, 'Hashing…');
  try {
    const d = await apiPost('/api/hash-generate', { text });
    let html = '';
    for (const [algo, hash] of Object.entries(d)) {
      html += `<div class="hash-row"><span class="algo">${algo.toUpperCase()}</span><span class="hash">${escapeHtml(hash)}</span></div>`;
    }
    out.innerHTML = html;
  } catch (e) { fail(out, e); }
}

async function runEncode() {
  const text = document.getElementById('enc-input').value;
  if (!text) return showToast('Enter text');
  const out = document.getElementById('enc-out');
  loading(out, 'Processing…');
  try {
    const d = await apiPost('/api/encode-decode', {
      text,
      method: document.getElementById('enc-method').value,
      operation: document.getElementById('enc-op').value,
      key: document.getElementById('enc-key').value,
    });
    out.innerHTML = `<div class="terminal">${escapeHtml(d.result)}</div>
      <div style="margin-top:14px"><button class="btn" style="padding:6px 16px;font-size:12.5px" onclick="copyText(document.querySelector('#enc-out .terminal').textContent)">Copy result</button></div>`;
  } catch (e) { fail(out, e); }
}

async function runPortScan() {
  const target = document.getElementById('scan-target').value.trim();
  if (!target) return showToast('Enter a target');
  const out = document.getElementById('scan-out');
  loading(out, 'Scanning…');
  try {
    const d = await apiPost('/api/port-scan', { target });
    let rows = '';
    if (d.open_ports.length === 0) rows = '<tr><td colspan="4" class="empty" style="padding:20px">No open ports found</td></tr>';
    else d.open_ports.forEach(p => {
      rows += `<tr><td><span class="badge-pill badge-warn">open</span></td><td class="mono">${p.port}</td><td>${escapeHtml(p.service)}</td><td class="mono" style="font-size:11px;color:var(--text-faint)">${escapeHtml(p.banner || '—')}</td></tr>`;
    });
    out.innerHTML = `
      <table style="margin-bottom:18px">
        <tr><td>Target</td><td class="mono">${escapeHtml(d.target)}</td></tr>
        <tr><td>IP</td><td class="mono">${d.ip}</td></tr>
        <tr><td>Open ports</td><td>${d.open_count} / ${d.total_scanned}</td></tr>
      </table>
      <table>
        <thead><tr><th style="width:70px">Status</th><th style="width:80px">Port</th><th>Service</th><th>Banner</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>`;
  } catch (e) { fail(out, e); }
}

async function runDns() {
  const domain = document.getElementById('dns-domain').value.trim();
  if (!domain) return showToast('Enter a domain');
  const out = document.getElementById('dns-out');
  loading(out, 'Querying…');
  try {
    const d = await apiPost('/api/dns-lookup', { domain });
    let rows = '';
    for (const t of ['A', 'AAAA', 'MX', 'TXT', 'NS', 'SOA', 'CNAME']) {
      const recs = d.records[t] || [];
      recs.forEach(r => { rows += `<tr><td class="mono">${t}</td><td class="mono">${escapeHtml(r.value)}</td><td class="mono" style="font-size:11px;color:var(--text-faint)">${r.ttl != null ? r.ttl + 's' : '—'}</td></tr>`; });
    }
    if (!rows) rows = '<tr><td colspan="3" class="empty" style="padding:20px">No records returned</td></tr>';
    out.innerHTML = `
      <table style="margin-bottom:18px">
        <tr><td>DNSSEC</td><td><span class="badge-pill ${d.dnssec_validated ? 'badge-pass' : 'badge-fail'}">${d.dnssec_validated ? 'validated' : 'not validated'}</span></td></tr>
        <tr><td>SPF</td><td><span class="badge-pill ${d.has_spf ? 'badge-pass' : 'badge-fail'}">${d.has_spf ? 'present' : 'missing'}</span></td></tr>
        <tr><td>DMARC</td><td><span class="badge-pill ${d.has_dmarc ? 'badge-pass' : 'badge-fail'}">${d.has_dmarc ? 'present' : 'missing'}</span></td></tr>
      </table>
      <table>
        <thead><tr><th style="width:80px">Type</th><th>Value</th><th style="width:100px">TTL</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>`;
  } catch (e) { fail(out, e); }
}

async function runSsl() {
  const host = document.getElementById('ssl-host').value.trim();
  if (!host) return showToast('Enter a host');
  const port = parseInt(document.getElementById('ssl-port').value) || 443;
  const out = document.getElementById('ssl-out');
  loading(out, 'Connecting…');
  try {
    const d = await apiPost('/api/ssl-analyze', { host, port });
    const c = d.certificate;
    const rows = d.checks.map(ch => `<tr><td style="width:56%">${escapeHtml(ch.name)}</td><td style="text-align:right"><span class="badge-pill ${ch.status === 'pass' ? 'badge-pass' : ch.status === 'warn' ? 'badge-warn' : 'badge-fail'}">${ch.status}</span></td></tr>`).join('');
    out.innerHTML = `
      <table style="margin-bottom:18px">
        <tr><td>Score</td><td>${d.score} / 100</td></tr>
        <tr><td>TLS version</td><td class="mono">${d.tls_version}</td></tr>
        <tr><td>Cipher</td><td class="mono">${escapeHtml(d.cipher)}</td></tr>
        <tr><td>Subject</td><td class="mono">${escapeHtml(c.subject)}</td></tr>
        <tr><td>Issuer</td><td class="mono">${escapeHtml(c.issuer)}</td></tr>
        <tr><td>Expires</td><td class="mono" style="color:${c.expired ? 'var(--danger)' : 'inherit'}">${escapeHtml(c.not_after)} (${c.days_remaining} days)</td></tr>
        <tr><td>SAN entries</td><td>${c.sans.length}</td></tr>
      </table>
      <h4 style="font-size:12px;margin:18px 0 8px;color:var(--text-faint);text-transform:uppercase;letter-spacing:0.8px">Certificate checks</h4>
      <table>${rows}</table>`;
  } catch (e) { fail(out, e); }
}

async function runSubdomain() {
  const domain = document.getElementById('sub-domain').value.trim();
  if (!domain) return showToast('Enter a domain');
  const out = document.getElementById('sub-out');
  loading(out, 'Enumerating…');
  try {
    const d = await apiPost('/api/subdomain-enum', { domain });
    const chips = d.subdomains.length
      ? d.subdomains.map(s => `<span class="badge-pill badge-pass" style="cursor:pointer;background:var(--surface);border-color:var(--border)" title="click to copy" onclick="copyText('${escapeHtml(s).replace(/'/g, '&#39;')}')">${escapeHtml(s)}</span>`).join(' ')
      : '<span class="empty">No subdomains found in CT logs.</span>';
    out.innerHTML = `
      <table style="margin-bottom:18px">
        <tr><td>Domain</td><td class="mono">${escapeHtml(d.domain)}</td></tr>
        <tr><td>Found</td><td>${d.count}</td></tr>
        <tr><td>Source</td><td class="mono">${escapeHtml(d.source)}</td></tr>
      </table>
      <h4 style="font-size:12px;margin:18px 0 8px;color:var(--text-faint);text-transform:uppercase;letter-spacing:0.8px">Discovered subdomains</h4>
      <div style="line-height:2">${chips}</div>`;
  } catch (e) { fail(out, e); }
}

async function runIp() {
  const ip = document.getElementById('ip-input').value.trim();
  if (!ip) return showToast('Enter an IP');
  const out = document.getElementById('ip-out');
  loading(out, 'Looking up…');
  try {
    const d = await apiPost('/api/ip-lookup', { ip });
    const f = v => v ? 'yes' : 'no';
    const rows = [
      ['IP', d.query],
      ['Country', d.country + ' (' + d.countryCode + ')'],
      ['Region', d.regionName + ' (' + d.region + ')'],
      ['City', d.city],
      ['ISP', d.isp],
      ['Organization', d.org],
      ['AS', d.as],
      ['Timezone', d.timezone],
      ['Mobile', f(d.mobile)],
      ['Proxy / VPN', f(d.proxy)],
      ['Hosting / DC', f(d.hosting)],
    ].map(([k, v]) => `<tr><td style="width:34%">${escapeHtml(k)}</td><td class="mono">${escapeHtml(String(v ?? 'N/A'))}</td></tr>`).join('');
    out.innerHTML = `<table>${rows}</table>
      <div style="margin-top:18px"><a href="https://www.google.com/maps?q=${d.lat},${d.lon}" target="_blank" rel="noopener" style="color:var(--primary)">View on map →</a></div>`;
  } catch (e) { fail(out, e); }
}

async function runHeaders() {
  const url = document.getElementById('headers-url').value.trim();
  if (!url) return showToast('Enter a URL');
  const out = document.getElementById('headers-out');
  loading(out, 'Auditing…');
  try {
    const d = await apiPost('/api/security-headers', { url });
    const gc = d.grade.startsWith('A') ? 'badge-pass' : (d.grade === 'B' || d.grade === 'C' ? 'badge-warn' : 'badge-fail');
    const rows = d.results.map(h => `<tr>
      <td style="width:42%">${escapeHtml(h.header)}</td>
      <td style="width:26%;text-align:right"><span class="badge-pill ${h.present ? 'badge-pass' : 'badge-fail'}">${h.present ? 'present' : 'missing'}</span></td>
      <td>${escapeHtml(h.description)}</td>
      <td style="text-align:right"><span class="badge-pill" style="border:none;background:transparent;color:var(--text-dim)">${h.severity}</span></td>
      <td class="mono" style="font-size:11px">${h.present ? escapeHtml(h.value) : '—'}</td>
    </tr>`).join('');
    out.innerHTML = `
      <table style="margin-bottom:18px">
        <tr><td>Grade</td><td><span class="badge-pill ${gc}">${d.grade}</span></td></tr>
        <tr><td>Score</td><td>${d.score}%</td></tr>
        <tr><td>URL</td><td class="mono">${escapeHtml(d.url)}</td></tr>
        <tr><td>Server</td><td class="mono">${escapeHtml(d.server)}</td></tr>
      </table>
      <table>
        <thead><tr><th style="width:150px">Header</th><th style="width:90px">State</th><th>Description</th><th style="width:90px">Severity</th><th style="width:200px">Value</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>`;
  } catch (e) { fail(out, e); }
}

async function runPhish() {
  const url = document.getElementById('phish-url').value.trim();
  if (!url) return showToast('Enter a URL');
  const out = document.getElementById('phish-out');
  loading(out, 'Analyzing…');
  try {
    const d = await apiPost('/api/phishing-check', { url });
    const ind = d.indicators.length
      ? d.indicators.map(i => `<tr><td style="width:44%">${escapeHtml(i.test)}</td><td style="text-align:right"><span class="badge-pill ${i.risk === 'High' || i.risk === 'Critical' ? 'badge-fail' : i.risk === 'Medium' ? 'badge-warn' : 'badge-pass'}">${i.risk}</span></td><td style="text-align:right;color:var(--text-faint)">+${i.pts}</td></tr>`).join('')
      : '<tr><td colspan="3" class="empty" style="padding:20px">No suspicious indicators found</td></tr>';
    out.innerHTML = `
      <table style="margin-bottom:18px">
        <tr><td>Risk score</td><td>${d.risk_score} / 100</td></tr>
        <tr><td>Verdict</td><td class="mono" style="color:${d.verdict_color}">${d.verdict}</td></tr>
        <tr><td>Domain</td><td class="mono">${escapeHtml(d.domain)}</td></tr>
      </table>
      <h4 style="font-size:12px;margin:18px 0 8px;color:var(--text-faint);text-transform:uppercase;letter-spacing:0.8px">Indicators (${d.indicators.length})</h4>
      <table>${ind}</table>`;
  } catch (e) { fail(out, e); }
}

async function runVuln() {
  const url = document.getElementById('vuln-url').value.trim();
  if (!url) return showToast('Enter a URL');
  const out = document.getElementById('vuln-out');
  loading(out, 'Scanning…');
  try {
    const d = await apiPost('/api/vuln-scan', { url });
    const rows = d.checks.map(c => `<tr>
      <td style="width:44%">${escapeHtml(c.name)}</td>
      <td style="text-align:right"><span class="badge-pill ${c.status === 'pass' ? 'badge-pass' : c.status === 'warn' ? 'badge-warn' : 'badge-fail'}">${c.status}</span></td>
      <td>${escapeHtml(c.detail)}</td>
      <td style="text-align:right"><span class="badge-pill" style="border:none;background:transparent;color:var(--text-dim)">${c.severity}</span></td>
    </tr>`).join('');
    out.innerHTML = `
      <table style="margin-bottom:18px">
        <tr><td>Score</td><td>${d.score} / 100</td></tr>
        <tr><td>Grade</td><td>${d.grade}</td></tr>
        <tr><td>Findings</td><td>${d.findings}</td></tr>
        <tr><td>URL</td><td class="mono">${escapeHtml(d.url)}</td></tr>
      </table>
      <h4 style="font-size:12px;margin:18px 0 8px;color:var(--text-faint);text-transform:uppercase;letter-spacing:0.8px">Checks (${d.checks.length})</h4>
      <table>${rows}</table>`;
  } catch (e) { fail(out, e); }
}

async function runDomain() {
  const domain = document.getElementById('domain-input').value.trim();
  if (!domain) return showToast('Enter a domain');
  const out = document.getElementById('domain-out');
  loading(out, 'Querying RDAP…');
  try {
    const d = await apiPost('/api/domain-intel', { domain });
    const fmt = v => v ? new Date(v).toLocaleDateString() : 'N/A';
    const flags = d.risk_flags.length
      ? d.risk_flags.map(f => `<div style="margin-bottom:6px"><span class="badge-pill badge-warn">risk</span> ${escapeHtml(f)}</div>`).join('')
      : '<div class="empty">No domain risk flags detected</div>';
    const ns = (d.nameservers || []).length ? d.nameservers.map(n => `<span class="badge-pill badge-pass" style="cursor:pointer;background:var(--surface);border-color:var(--border)" title="click to copy" onclick="copyText('${escapeHtml(n).replace(/'/g, '&#39;')}')">${escapeHtml(n)}</span>`).join(' ') : '<span class="empty">—</span>';
    out.innerHTML = `
      <table style="margin-bottom:18px">
        <tr><td>Domain</td><td class="mono">${escapeHtml(d.domain)}</td></tr>
        <tr><td>Registrar</td><td class="mono">${escapeHtml(d.registrar)}</td></tr>
        <tr><td>Registered</td><td class="mono">${fmt(d.registered)}</td></tr>
        <tr><td>Expires</td><td class="mono">${fmt(d.expires)}</td></tr>
        <tr><td>Updated</td><td class="mono">${fmt(d.updated)}</td></tr>
        <tr><td>Nameservers</td><td>${ns}</td></tr>
      </table>
      <h4 style="font-size:12px;margin:18px 0 8px;color:var(--text-faint);text-transform:uppercase;letter-spacing:0.8px">Risk assessment</h4>
      <div>${flags}</div>`;
  } catch (e) { fail(out, e); }
}

async function runIoc() {
  const text = document.getElementById('ioc-input').value;
  if (!text.trim()) return showToast('Paste text');
  const out = document.getElementById('ioc-out');
  loading(out, 'Extracting…');
  try {
    const d = await apiPost('/api/ioc-analyzer', { text });
    const group = (title, items) => items.length
      ? `<div style="margin-bottom:14px"><span style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.6px;color:var(--text-faint)">${title} (${items.length})</span><div style="margin-top:6px;line-height:2">${items.map(i => `<span class="badge-pill badge-pass" style="cursor:pointer;background:var(--surface);border-color:var(--border)" title="click to copy" onclick="copyText('${escapeHtml(i).replace(/'/g, '&#39;')}')">${escapeHtml(i)}</span>`).join(' ')}</div></div>`
      : '';
    const ind = d.indicators.length
      ? d.indicators.map(i => `<div style="margin-bottom:6px"><span class="badge-pill ${i.risk === 'High' ? 'badge-fail' : i.risk === 'Medium' ? 'badge-warn' : 'badge-pass'}">${i.risk}</span> <span style="font-size:12.5px">${escapeHtml(i.test)}</span> <span style="font-size:11px;color:var(--text-faint)">+${i.pts}</span></div>`).join('')
      : '<div class="empty">No suspicious indicators found</div>';
    out.innerHTML = `
      <table style="margin-bottom:18px">
        <tr><td>Risk score</td><td>${d.risk_score} / 100</td></tr>
        <tr><td>Verdict</td><td class="mono">${d.verdict}</td></tr>
        <tr><td>Entropy</td><td class="mono">${d.entropy} bits / char</td></tr>
      </table>
      ${group('IP addresses', d.iocs.ip_addresses)}
      ${group('URLs', d.iocs.urls)}
      ${group('Domains', d.iocs.domains)}
      ${group('Emails', d.iocs.emails)}
      ${group('Hashes', d.iocs.hashes)}
      ${group('Base64 blobs', d.iocs.base64_blobs)}
      <h4 style="font-size:12px;margin:18px 0 8px;color:var(--text-faint);text-transform:uppercase;letter-spacing:0.8px">Indicators (${d.indicators.length})</h4>
      <div style="font-size:12.5px">${ind}</div>`;
  } catch (e) { fail(out, e); }
}

async function runAudit() {
  const url = document.getElementById('audit-url').value.trim();
  if (!url) return showToast('Enter a target URL');
  const out = document.getElementById('audit-out');
  loading(out, 'Auditing…');
  try {
    const d = await apiPost('/api/security-audit', { url });
    const gc = d.grade.startsWith('A') ? 'badge-pass' : (d.grade === 'B' || d.grade === 'C' ? 'badge-warn' : 'badge-fail');
    const sections = [
      ['headers', 'Security Headers', 25],
      ['ssl', 'SSL / TLS Certificate', 20],
      ['vulnerabilities', 'Vulnerability Scan', 20],
      ['dns', 'DNS Posture', 15],
      ['phishing', 'Phishing Heuristics', 10],
      ['domain', 'Domain Intelligence', 10],
    ];
    let secHtml = '';
    sections.forEach(([key, title, weight]) => {
      const data = d.sections[key];
      const score = d.section_scores[key];
      const err = d.errors[key];
      secHtml += `
        <div style="border:1px solid var(--border);border-radius:var(--radius-sm);margin:0 0 10px;padding:12px 16px;background:var(--surface)">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
            <div style="font-size:13px;font-weight:600">${escapeHtml(title)}</div>
            <div style="display:flex;gap:10px;align-items:center">
              ${data ? `<span class="badge-pill ${score >= 80 ? 'badge-pass' : score >= 55 ? 'badge-warn' : 'badge-fail'}">${score} / 100</span>` : `<span class="badge-pill badge-fail">failed</span>`}
              <span class="badge-pill" style="border:none;background:transparent;color:var(--text-dim)">${weight}</span>
            </div>
          </div>
          ${data ? renderAuditSection(key, data) : `<div class="terminal" style="margin-top:8px"><span class="err">${escapeHtml(err || 'Check failed')}</span></div>`}
        </div>`;
    });
    const recs = d.recommendations.length
      ? d.recommendations.map(r => `<li style="margin-bottom:6px">${escapeHtml(r)}</li>`).join('')
      : '<li style="color:var(--success)">No critical recommendations</li>';
    out.innerHTML = `
      <table style="margin-bottom:20px">
        <tr><td>Composite score</td><td style="font-weight:700">${d.composite_score} / 100</td></tr>
        <tr><td>Grade</td><td><span class="badge-pill ${gc}">${d.grade}</span></td></tr>
        <tr><td>Target</td><td class="mono">${escapeHtml(d.target)}</td></tr>
        <tr><td>Suites completed</td><td>${Object.keys(d.sections).length} / 6</td></tr>
        <tr><td>Recommendations</td><td>${d.recommendations.length}</td></tr>
      </table>
      <h4 style="font-size:12px;margin:18px 0 10px;color:var(--text-faint);text-transform:uppercase;letter-spacing:0.8px">Suite breakdown</h4>
      ${secHtml}
      <h4 style="font-size:12px;margin:18px 0 10px;color:var(--text-faint);text-transform:uppercase;letter-spacing:0.8px">Recommendations</h4>
      <ul style="margin:0;padding-left:20px">${recs}</ul>`;
    loadRecentAudits();
  } catch (e) { fail(out, e); }
}

function renderAuditSection(key, data) {
  if (key === 'headers') {
    const rows = data.results.map(h => `<tr><td style="width:40%">${escapeHtml(h.header)}</td><td style="text-align:right"><span class="badge-pill ${h.present ? 'badge-pass' : 'badge-fail'}">${h.present ? 'present' : 'missing'}</span></td><td>${escapeHtml(h.description)}</td></tr>`).join('');
    return `<table style="margin-top:8px">${rows}</table>`;
  }
  if (key === 'ssl') {
    const rows = data.checks.map(ch => `<tr><td style="width:56%">${escapeHtml(ch.name)}</td><td style="text-align:right"><span class="badge-pill ${ch.status === 'pass' ? 'badge-pass' : ch.status === 'warn' ? 'badge-warn' : 'badge-fail'}">${ch.status}</span></td></tr>`).join('');
    return `<table style="margin-top:8px">${rows}</table>`;
  }
  if (key === 'vulnerabilities') {
    const rows = data.checks.map(ch => `<tr><td style="width:56%">${escapeHtml(ch.name)}</td><td style="text-align:right"><span class="badge-pill ${ch.status === 'pass' ? 'badge-pass' : ch.status === 'warn' ? 'badge-warn' : 'badge-fail'}">${ch.status}</span></td><td>${escapeHtml(ch.detail)}</td></tr>`).join('');
    return `<table style="margin-top:8px">${rows}</table>`;
  }
  if (key === 'dns') {
    const n = Object.values(data.records || {}).reduce((a, r) => a + r.length, 0);
    return `<table style="margin-top:8px">
      <tr><td>DNSSEC</td><td><span class="badge-pill ${data.dnssec_validated ? 'badge-pass' : 'badge-fail'}">${data.dnssec_validated ? 'validated' : 'not validated'}</span></td></tr>
      <tr><td>SPF</td><td><span class="badge-pill ${data.has_spf ? 'badge-pass' : 'badge-fail'}">${data.has_spf ? 'present' : 'missing'}</span></td></tr>
      <tr><td>DMARC</td><td><span class="badge-pill ${data.has_dmarc ? 'badge-pass' : 'badge-fail'}">${data.has_dmarc ? 'present' : 'missing'}</span></td></tr>
      <tr><td>Records</td><td>${n}</td></tr>
    </table>`;
  }
  if (key === 'phishing') {
    const ind = data.indicators.length
      ? data.indicators.map(i => `<div style="margin-bottom:4px"><span class="badge-pill ${i.risk === 'High' || i.risk === 'Critical' ? 'badge-fail' : i.risk === 'Medium' ? 'badge-warn' : 'badge-pass'}">${i.risk}</span> ${escapeHtml(i.test)}</div>`).join('')
      : '<div class="empty">No phishing indicators</div>';
    return `<div style="margin-top:8px">${ind}</div>`;
  }
  if (key === 'domain') {
    const flags = data.risk_flags.length
      ? data.risk_flags.map(f => `<div style="margin-bottom:4px"><span class="badge-pill badge-warn">risk</span> ${escapeHtml(f)}</div>`).join('')
      : '<div class="empty">No risk flags</div>';
    return `<table style="margin-top:8px">
      <tr><td>Registrar</td><td>${escapeHtml(data.registrar)}</td></tr>
      <tr><td>Registered</td><td>${data.registered ? new Date(data.registered).toLocaleDateString() : 'N/A'}</td></tr>
      <tr><td>Expires</td><td>${data.expires ? new Date(data.expires).toLocaleDateString() : 'N/A'}</td></tr>
    </table><div style="margin-top:8px">${flags}</div>`;
  }
  return '';
}
