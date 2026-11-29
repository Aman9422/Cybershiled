/* ════════════════════════════════════════════════════════════════
   CyberShield × NexGuard — core app shell
   Navigation, theme, search, shared utilities, health & recent audits
   ════════════════════════════════════════════════════════════════ */

const SECTION_TITLES = {
  'dashboard': ['Dashboard', 'Security operations overview'],
  'password-analyzer': ['Password Analyzer', 'Identity & Cryptography · CyberShield'],
  'password-generator': ['Password Generator', 'Identity & Cryptography · CyberShield'],
  'hash-generator': ['Hash Generator', 'Identity & Cryptography · CyberShield'],
  'encoder-decoder': ['Encoder / Decoder', 'Identity & Cryptography · CyberShield'],
  'port-scanner': ['Port Scanner', 'Network Defence · CyberShield'],
  'dns-lookup': ['DNS Lookup', 'Network Defence · NexGuard'],
  'ssl-analyzer': ['SSL/TLS Analyzer', 'Network Defence · NexGuard'],
  'subdomain-enum': ['Subdomain Enumeration', 'Network Defence · NexGuard'],
  'ip-lookup': ['IP Lookup', 'Network Defence · CyberShield'],
  'security-headers': ['Security Headers', 'Web & Threat Intel · CyberShield'],
  'phishing-detector': ['Phishing Detector', 'Web & Threat Intel · CyberShield'],
  'vuln-scanner': ['Vulnerability Scanner', 'Web & Threat Intel · NexGuard'],
  'domain-intel': ['Domain Intelligence', 'Web & Threat Intel · NexGuard'],
  'ioc-analyzer': ['IOC Analyzer', 'Web & Threat Intel · NexGuard'],
  'security-audit': ['Unified Security Audit', 'Command Centre · NexGuard'],
};

function navigate(section) {
  document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  document.getElementById('sec-' + section)?.classList.add('active');
  document.querySelector(`.nav-item[data-section="${section}"]`)?.classList.add('active');
  const [title, subtitle] = SECTION_TITLES[section] || [section, ''];
  document.getElementById('topbarTitle').textContent = title;
  document.getElementById('topbarSubtitle').textContent = subtitle;
  if (section === 'dashboard') loadRecentAudits();
  if (window.innerWidth <= 768) toggleSidebar();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

document.querySelectorAll('.nav-item').forEach(item => {
  item.addEventListener('click', () => navigate(item.dataset.section));
});

function toggleSidebar() {
  document.getElementById('sidebar').classList.toggle('open');
  document.getElementById('overlay').classList.toggle('open');
}

/* ── Theme toggle (persisted) ── */
function applyThemeIcon() {
  const dark = document.documentElement.dataset.theme === 'dark';
  document.getElementById('themeToggle').textContent = dark ? '☀️' : '🌙';
}
function toggleTheme() {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem('csng-theme', next); } catch (e) {}
  applyThemeIcon();
}
applyThemeIcon();

/* ── Sidebar tool search ── */
document.getElementById('navSearch').addEventListener('input', e => {
  const q = e.target.value.trim().toLowerCase();
  document.querySelectorAll('.nav-item').forEach(item => {
    const hay = (item.dataset.search || '') + ' ' + item.textContent.toLowerCase();
    item.classList.toggle('hidden', q !== '' && !hay.includes(q));
  });
});

/* ── Utilities ── */
function showToast(msg, duration = 2500) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  setTimeout(() => t.classList.remove('show'), duration);
}

function copyText(text) {
  navigator.clipboard.writeText(text).then(() => showToast('📋 Copied to clipboard!'));
}

function togglePwdVisibility(inputId, btn) {
  const inp = document.getElementById(inputId);
  if (inp.type === 'password') { inp.type = 'text'; btn.textContent = '🙈'; }
  else { inp.type = 'password'; btn.textContent = '👁️'; }
}

function loading(elementId, text = 'Processing…') {
  const el = document.getElementById(elementId);
  el.classList.add('show');
  el.innerHTML = `<div class="loading-overlay"><div class="loader"></div> ${text}</div>`;
}

async function apiPost(url, data) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data)
  });
  const json = await res.json();
  if (!res.ok) throw new Error(json.error || 'Request failed');
  return json;
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str == null ? '' : String(str);
  return div.innerHTML;
}

function scoreRing(score, label, color) {
  const circumference = 2 * Math.PI * 48;
  const offset = circumference - (Math.max(0, Math.min(100, score)) / 100) * circumference;
  return `
    <div class="score-ring">
      <svg width="120" height="120" viewBox="0 0 120 120">
        <circle class="bg" cx="60" cy="60" r="48"/>
        <circle class="fg" cx="60" cy="60" r="48" stroke="${color}"
          stroke-dasharray="${circumference}" stroke-dashoffset="${offset}"/>
      </svg>
      <div class="score-value">
        <div class="num" style="color:${color}">${score}</div>
        <div class="lbl">${label}</div>
      </div>
    </div>`;
}

function scoreColor(score) {
  if (score >= 80) return 'var(--success)';
  if (score >= 55) return 'var(--warn)';
  return 'var(--danger)';
}

function errorBox(el, e) {
  el.innerHTML = `<div class="terminal"><span class="err">Error: ${escapeHtml(e.message)}</span></div>`;
}

/* ── Health pill ── */
async function checkHealth() {
  const dot = document.getElementById('healthDot');
  const text = document.getElementById('healthText');
  try {
    const res = await fetch('/api/health');
    const d = await res.json();
    if (res.ok) {
      dot.classList.add('ok');
      text.textContent = `API online · ${d.tools} tools`;
    } else {
      text.textContent = 'API degraded';
    }
  } catch (e) {
    text.textContent = 'API offline';
  }
}
checkHealth();

/* ── Recent audits (dashboard) ── */
async function loadRecentAudits() {
  const el = document.getElementById('recentAudits');
  if (!el) return;
  try {
    const res = await fetch('/api/recent-audits');
    const d = await res.json();
    if (!d.audits || d.audits.length === 0) {
      el.innerHTML = '<div class="empty-note">No audits run yet this session. Run a Unified Security Audit to see it here.</div>';
      return;
    }
    el.innerHTML = d.audits.map(a => `
      <div class="recent-item" onclick="navigate('security-audit')">
        <span class="badge badge-${a.grade.startsWith('A') || a.grade === 'B' ? 'green' : a.grade === 'C' || a.grade === 'D' ? 'orange' : 'red'}">${a.grade}</span>
        <span class="ri-target">${escapeHtml(a.target)}</span>
        <span class="ri-time">${a.composite_score}/100 · ${a.sections_completed} suites · ${new Date(a.timestamp).toLocaleTimeString()}</span>
      </div>`).join('');
  } catch (e) {
    el.innerHTML = '<div class="empty-note">Could not load recent audits.</div>';
  }
}
loadRecentAudits();

/* Keyboard shortcut: Escape to go to Dashboard */
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') navigate('dashboard');
});
