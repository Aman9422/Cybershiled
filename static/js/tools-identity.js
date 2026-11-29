/* ════════════════════════════════════════════════════════════════
   Identity & Cryptography tools (CyberShield legacy)
   Password Analyzer · Password Generator · Hash Generator · Encoder/Decoder
   ════════════════════════════════════════════════════════════════ */

async function analyzePassword() {
  const pwd = document.getElementById('pwd-input').value;
  if (!pwd) return showToast('⚠️ Enter a password first');
  loading('pwd-result', 'Analyzing password…');
  try {
    const d = await apiPost('/api/password-analyze', { password: pwd });
    const pct = (d.score / d.max_score) * 100;

    const checkLabels = {
      min_length_8: 'At least 8 characters',
      min_length_12: 'At least 12 characters',
      min_length_16: 'At least 16 characters',
      has_uppercase: 'Contains uppercase letter',
      has_lowercase: 'Contains lowercase letter',
      has_digit: 'Contains digit',
      has_special: 'Contains special character',
      no_common: 'Not a common password',
      no_repeating: 'No repeating characters (3+)',
      no_sequential: 'No sequential patterns',
    };

    let checksHtml = '';
    for (const [key, label] of Object.entries(checkLabels)) {
      const pass = d.checks[key];
      checksHtml += `<li><span class="ico ${pass ? 'pass' : 'fail'}">${pass ? '✅' : '❌'}</span>${label}</li>`;
    }

    document.getElementById('pwd-result').innerHTML = `
      <div class="result-flex">
        <div class="result-side">
          ${scoreRing(pct, 'Score', d.color)}
          <div style="font-weight:700;font-size:1.05rem;color:${d.color}">${d.strength}</div>
          <div style="margin-top:10px;font-size:.8rem;color:var(--text-3)">
            Entropy: <strong style="color:var(--text)">${d.entropy} bits</strong>
          </div>
        </div>
        <div class="result-main">
          <div class="stat-grid">
            <div class="ip-item">
              <div class="ip-label">Length</div>
              <div class="ip-value">${d.length} characters</div>
            </div>
            <div class="ip-item">
              <div class="ip-label">Crack Time</div>
              <div class="ip-value" style="color:${d.crack_time === 'Instantly' ? 'var(--danger)' : 'var(--success)'}">${d.crack_time}</div>
            </div>
            <div class="ip-item" style="grid-column:span 2">
              <div class="ip-label">Breach Status</div>
              <div class="ip-value" style="color:${d.breached ? 'var(--danger)' : 'var(--success)'}">
                ${d.breached ? '⚠️ BREACHED — found ' + d.breach_count.toLocaleString() + ' times in data breaches!' : '✅ Not found in known data breaches'}
              </div>
            </div>
          </div>
          <h4 class="sub-heading">Security Checks</h4>
          <ul class="check-list">${checksHtml}</ul>
        </div>
      </div>`;
  } catch (e) { errorBox(document.getElementById('pwd-result'), e); }
}

async function generatePassword() {
  loading('gen-result', 'Generating…');
  try {
    const d = await apiPost('/api/password-generate', {
      length: parseInt(document.getElementById('gen-length').value),
      uppercase: document.getElementById('gen-upper').checked,
      lowercase: document.getElementById('gen-lower').checked,
      digits: document.getElementById('gen-digits').checked,
      special: document.getElementById('gen-special').checked,
      exclude_ambiguous: document.getElementById('gen-ambiguous').checked,
    });
    document.getElementById('gen-result').innerHTML = `
      <div style="text-align:center;padding:8px 0">
        <div style="font-size:.72rem;color:var(--text-3);margin-bottom:10px;text-transform:uppercase;letter-spacing:.08em">Generated Password (${d.length} chars)</div>
        <div style="font-family:var(--mono);font-size:1.25rem;word-break:break-all;background:var(--surface-2);padding:20px;border-radius:9px;border:1px solid var(--border);letter-spacing:1px;color:var(--primary);margin-bottom:16px" id="gen-pwd-text">${escapeHtml(d.password)}</div>
        <div class="btn-group" style="justify-content:center">
          <button class="btn btn-secondary btn-sm" onclick="copyText(document.getElementById('gen-pwd-text').textContent)">📋 Copy</button>
          <button class="btn btn-secondary btn-sm" onclick="generatePassword()">🔄 Regenerate</button>
        </div>
      </div>`;
  } catch (e) { errorBox(document.getElementById('gen-result'), e); }
}

async function generateHash() {
  const text = document.getElementById('hash-input').value;
  if (!text) return showToast('⚠️ Enter text to hash');
  loading('hash-result', 'Hashing…');
  try {
    const d = await apiPost('/api/hash-generate', { text });
    let html = '';
    for (const [algo, hash] of Object.entries(d)) {
      html += `<div class="hash-row">
        <span class="algo">${algo}</span>
        <span class="hash">${hash}</span>
        <button class="copy-btn" onclick="copyText('${hash}')" aria-label="Copy hash">📋</button>
      </div>`;
    }
    document.getElementById('hash-result').innerHTML = `<div class="panel">${html}</div>`;
  } catch (e) { errorBox(document.getElementById('hash-result'), e); }
}

function toggleKeyField() {
  const m = document.getElementById('enc-method').value;
  document.getElementById('key-group').style.display = ['caesar', 'xor'].includes(m) ? '' : 'none';
}

async function encodeDecode() {
  const text = document.getElementById('enc-input').value;
  if (!text) return showToast('⚠️ Enter text first');
  loading('enc-result', 'Processing…');
  try {
    const d = await apiPost('/api/encode-decode', {
      text,
      method: document.getElementById('enc-method').value,
      operation: document.getElementById('enc-operation').value,
      key: document.getElementById('enc-key').value,
    });
    document.getElementById('enc-result').innerHTML = `
      <div style="font-size:.72rem;color:var(--text-3);margin-bottom:8px;text-transform:uppercase;letter-spacing:.08em">
        ${d.operation === 'encode' ? 'Encoded' : 'Decoded'} Result (${d.method})
      </div>
      <div class="terminal" id="enc-output">${escapeHtml(d.result)}</div>
      <div class="btn-group" style="margin-top:12px">
        <button class="btn btn-secondary btn-sm" onclick="copyText(document.getElementById('enc-output').textContent)">📋 Copy Result</button>
      </div>`;
  } catch (e) { errorBox(document.getElementById('enc-result'), e); }
}
