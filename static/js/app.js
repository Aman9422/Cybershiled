/* ════════════════════════════════════════════════════════════════════
   Bastion — app shell
   Navigation, theme, rail search, health pill, shared utilities
   ════════════════════════════════════════════════════════════════════ */

const TOOLS = [
  { id: 'dashboard', suite: 'Overview', origin: null, search: 'dashboard platform overview' },
  { id: 'suites', suite: 'Overview', origin: null, search: 'suites tools reference' },
  { id: 'password-analyzer', suite: 'Identity & Cryptography', origin: 'CyberShield', search: 'password strength entropy breach crack' },
  { id: 'password-generator', suite: 'Identity & Cryptography', origin: 'CyberShield', search: 'password generator secure random' },
  { id: 'hash-generator', suite: 'Identity & Cryptography', origin: 'CyberShield', search: 'hash md5 sha blake digest' },
  { id: 'encoder-decoder', suite: 'Identity & Cryptography', origin: 'CyberShield', search: 'encode decode base64 hex caesar rot13 xor morse' },
  { id: 'port-scanner', suite: 'Network Defence', origin: 'CyberShield', search: 'port scan tcp network' },
  { id: 'dns-lookup', suite: 'Network Defence', origin: 'NexGuard', search: 'dns lookup records spf dmarc dnssec' },
  { id: 'ssl-analyzer', suite: 'Network Defence', origin: 'NexGuard', search: 'ssl tls certificate cipher' },
  { id: 'subdomain-enum', suite: 'Network Defence', origin: 'NexGuard', search: 'subdomain enumeration crt.sh recon' },
  { id: 'ip-lookup', suite: 'Network Defence', origin: 'CyberShield', search: 'ip geolocation isp asn' },
  { id: 'security-headers', suite: 'Web & Threat Intel', origin: 'CyberShield', search: 'security headers csp hsts audit' },
  { id: 'phishing-detector', suite: 'Web & Threat Intel', origin: 'CyberShield', search: 'phishing url detector risk' },
  { id: 'vuln-scanner', suite: 'Web & Threat Intel', origin: 'NexGuard', search: 'vulnerability scanner exposure cookies' },
  { id: 'domain-intel', suite: 'Web & Threat Intel', origin: 'NexGuard', search: 'domain rdap registrar intel' },
  { id: 'ioc-analyzer', suite: 'Web & Threat Intel', origin: 'NexGuard', search: 'ioc indicator compromise extract' },
  { id: 'security-audit', suite: 'Command Centre', origin: 'NexGuard', search: 'security audit unified score' },
];

const SECTION_TITLES = {
  'dashboard': ['Platform', 'Unified security operations overview'],
  'suites': ['Tool suites', 'Fifteen tools across four suites'],
  'password-analyzer': ['Password Analyzer', 'Strength, entropy, crack time, breach check'],
  'password-generator': ['Password Generator', 'Cryptographically secure random passwords'],
  'hash-generator': ['Hash Generator', 'MD5, SHA-1/256/512, SHA3, BLAKE2'],
  'encoder-decoder': ['Encoder / Decoder', 'Base64, hex, binary, URL, Caesar, ROT13, XOR, Morse'],
  'port-scanner': ['Port Scanner', '27 common ports on a public target'],
  'dns-lookup': ['DNS Lookup', 'Records via DNS-over-HTTPS, SPF / DMARC'],
  'ssl-analyzer': ['SSL/TLS Analyzer', 'Certificate validity, SAN, cipher, score'],
  'subdomain-enum': ['Subdomain Enumeration', 'Passive recon via crt.sh CT logs'],
  'ip-lookup': ['IP Lookup', 'Geolocation, ISP, ASN, proxy flags'],
  'security-headers': ['Security Headers', 'Ten headers, weighted grade'],
  'phishing-detector': ['Phishing Detector', 'Thirteen heuristic checks, risk score'],
  'vuln-scanner': ['Vulnerability Scanner', 'Eleven passive checks, 0–100 score'],
  'domain-intel': ['Domain Intelligence', 'RDAP registration data and risk flags'],
  'ioc-analyzer': ['IOC Analyzer', 'Extract IPs, URLs, hashes, emails'],
  'security-audit': ['Unified Security Audit', 'Six suites, one weighted score'],
};

function showSection(section, anchor) {
  document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
  document.querySelectorAll('.tool').forEach(t => t.classList.remove('active'));
  document.getElementById('sec-' + section)?.classList.add('active');

  const railItem = document.querySelector(`.rail .tool[data-section="${section}"]`);
  if (railItem) railItem.classList.add('active');

  const [title, sub] = SECTION_TITLES[section] || [section, ''];
  document.getElementById('pageTitle').textContent = title;
  document.getElementById('pageSub').textContent = sub;
  document.title = title + ' | Bastion';
  window.scrollTo(0, 0);
  if (anchor) anchor.blur();
  if (section === 'dashboard') loadRecentAudits();
  return false;
}

function renderRail() {
  const groups = {};
  TOOLS.forEach(t => { if (!groups[t.suite]) groups[t.suite] = []; groups[t.suite].push(t); });
  const rail = document.getElementById('railGroups');
  let html = '';
  Object.entries(groups).forEach(([suite, items]) => {
    html += `<div class="suite-group"><div class="suite-title">${escapeHtml(suite)}</div>`;
    items.forEach(t => {
      if (t.id === 'dashboard' || t.id === 'suites') {
        html += `<a href="#" class="tool" data-section="${t.id}" data-search="${escapeHtml(t.search)}" onclick="return showSection('${t.id}', this)">${t.id === 'dashboard' ? 'Platform' : 'Suites'}</a>`;
      } else {
        const obadge = t.origin ? `<span class="origin-badge">${t.origin === 'CyberShield' ? 'CS' : 'NG'}</span>` : '';
        const tname = t.id === 'password-analyzer' ? 'Password Analyzer'
          : t.id === 'password-generator' ? 'Password Generator'
          : t.id === 'hash-generator' ? 'Hash Generator'
          : t.id === 'encoder-decoder' ? 'Encoder / Decoder'
          : t.id === 'port-scanner' ? 'Port Scanner'
          : t.id === 'dns-lookup' ? 'DNS Lookup'
          : t.id === 'ssl-analyzer' ? 'SSL/TLS Analyzer'
          : t.id === 'subdomain-enum' ? 'Subdomain Enumeration'
          : t.id === 'ip-lookup' ? 'IP Lookup'
          : t.id === 'security-headers' ? 'Security Headers'
          : t.id === 'phishing-detector' ? 'Phishing Detector'
          : t.id === 'vuln-scanner' ? 'Vulnerability Scanner'
          : t.id === 'domain-intel' ? 'Domain Intelligence'
          : t.id === 'ioc-analyzer' ? 'IOC Analyzer'
          : t.id === 'security-audit' ? 'Unified Security Audit'
          : t.id;
        html += `<a href="#" class="tool" data-section="${t.id}" data-search="${escapeHtml(t.search)}" onclick="return showSection('${t.id}', this)">${escapeHtml(tname)}${obadge}</a>`;
      }
    });
    html += '</div>';
  });
  rail.innerHTML = html;
}

function toggleTheme() {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem('bastion-theme', next); } catch (e) {}
  const icon = document.querySelector('.theme-icon');
  if (icon) icon.textContent = next === 'dark' ? '☀️' : '🌙';
}

/* ═ utilities ═ */
function showToast(msg, ms = 2500) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  setTimeout(() => t.classList.remove('show'), ms);
}

function copyText(text) {
  navigator.clipboard.writeText(text).then(() => showToast('Copied'));
}

function escapeHtml(str) {
  const d = document.createElement('div');
  d.textContent = str == null ? '' : String(str);
  return d.innerHTML;
}

function loading(el, text = 'Working…') {
  el.classList.remove('empty');
  el.innerHTML = `<div class="empty" style="text-align:left">${escapeHtml(text)}</div>`;
}

async function apiPost(path, body) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {}),
  });
  const json = await res.json();
  if (!res.ok) throw new Error(json.error || 'Request failed');
  return json;
}

function fail(el, err) {
  el.innerHTML = `<div class="terminal"><span class="err">Error: ${escapeHtml(err.message)}</span></div>`;
}

/* ═ health ═ */
async function checkHealth() {
  const pill = document.getElementById('healthPill');
  const dot = pill.querySelector('.dot');
  try {
    const res = await fetch('/api/health');
    const d = await res.json();
    dot.classList.add('ok');
    pill.querySelector('span:last-child').textContent = `API online · ${d.tools} tools`;
  } catch (e) {
    pill.querySelector('span:last-child').textContent = 'API offline';
  }
}
checkHealth();

/* ═ recent audits (dashboard table) ═ */
async function loadRecentAudits() {
  const el = document.getElementById('recentAuditsPanel');
  try {
    const res = await fetch('/api/recent-audits');
    const d = await res.json();
    if (!d.audits || d.audits.length === 0) {
      el.innerHTML = '<div class="empty">No audits run yet this session. Run a unified security audit to populate this table.</div>';
      return;
    }
    const rows = d.audits.map(a => {
      let gclass = 'badge-fail';
      if (a.grade.startsWith('A') || a.grade === 'B') gclass = 'badge-pass';
      else if (a.grade === 'C' || a.grade === 'D') gclass = 'badge-warn';
      return `<tr>
        <td><span class="badge-pill ${gclass}">${a.grade}</span></td>
        <td class="mono" style="font-size:12px">${escapeHtml(a.target)}</td>
        <td>${a.composite_score} / 100</td>
        <td>${a.sections_completed} suites</td>
        <td class="mono" style="font-size:11px;color:var(--text-faint)">${new Date(a.timestamp).toLocaleString()}</td>
      </tr>`;
    }).join('');
    el.innerHTML = `<table>
      <thead><tr><th>Grade</th><th>Target</th><th>Score</th><th>Suites</th><th>At</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
  } catch (e) {
    el.innerHTML = '<div class="empty">Could not load recent audits.</div>';
  }
}
loadRecentAudits();

document.addEventListener('keydown', e => {
  if (e.key === 'Escape') showSection('dashboard');
});

renderRail();

document.getElementById('railSearch').addEventListener('input', e => {
  const q = e.target.value.trim().toLowerCase();
  document.querySelectorAll('.rail .tool').forEach(t => {
    const hay = (t.dataset.search || '') + ' ' + t.textContent.toLowerCase();
    t.style.display = (q === '' || hay.includes(q)) ? '' : 'none';
  });
});
