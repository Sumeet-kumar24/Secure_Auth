/* ─── SecureAuth OS Dashboard — app.js ─────────────── */
'use strict';

/* ════════════════════════════════════════════════════
   DATA
════════════════════════════════════════════════════ */
const THREATS_DATA = [
  { time: '09:41', type: 'overflow', src: '10.0.0.23', target: 'login_handler()', severity: 'high', status: 'blocked' },
  { time: '09:40', type: 'brute', src: '209.1.2.44', target: '/auth/token', severity: 'high', status: 'blocked' },
  { time: '09:35', type: 'trapdoor', src: 'libpam.so.0', target: 'auth chain', severity: 'medium', status: 'review' },
  { time: '09:28', type: 'replay', src: 'tkn_0x4f2a', target: 'session api', severity: 'medium', status: 'blocked' },
  { time: '09:14', type: 'brute', src: '172.16.8.5', target: '/sudo', severity: 'low', status: 'blocked' },
  { time: '08:59', type: 'overflow', src: '10.0.0.18', target: 'pam_auth()', severity: 'high', status: 'blocked' },
  { time: '08:44', type: 'trapdoor', src: 'libssl.so.3', target: 'tls handshake', severity: 'low', status: 'cleared' },
  { time: '08:31', type: 'brute', src: '45.33.100.2', target: '/auth/login', severity: 'high', status: 'blocked' },
];

const AUDIT_LOGS = [
  { time: '09:41:02', level: 'success', msg: 'MFA success — alice@corp [TOTP]', source: 'pam_sam' },
  { time: '09:40:58', level: 'error', msg: 'Buffer overflow attempt blocked — pid 1823 / login_handler()', source: 'kernel' },
  { time: '09:40:11', level: 'success', msg: 'MFA success — bob@corp [FIDO2]', source: 'pam_sam' },
  { time: '09:38:55', level: 'success', msg: 'Session token issued — carol@corp', source: 'session' },
  { time: '09:35:22', level: 'warning', msg: 'Trapdoor pattern detected — libpam.so.0 hash mismatch', source: 'scanner' },
  { time: '09:31:04', level: 'error', msg: 'Brute-force lockout — 209.1.2.44 (32 attempts in 60s)', source: 'firewall' },
  { time: '09:28:44', level: 'success', msg: 'MFA success — dave@corp [Biometric]', source: 'pam_sam' },
  { time: '09:22:10', level: 'info', msg: 'Policy reload triggered by admin@corp', source: 'pam_conf' },
  { time: '09:18:33', level: 'warning', msg: 'MFA timeout — eve@corp (30s window expired)', source: 'totp' },
  { time: '09:14:01', level: 'error', msg: 'Sudo brute-force attempt — 172.16.8.5 blocked', source: 'firewall' },
  { time: '09:11:55', level: 'success', msg: 'Key rotation complete — session signing key', source: 'keymgr' },
  { time: '09:08:44', level: 'info', msg: 'ASLR re-randomised — next cycle in 3600s', source: 'kernel' },
  { time: '09:02:19', level: 'success', msg: 'Trapdoor scan complete — 247 libs verified clean', source: 'scanner' },
  { time: '08:59:07', level: 'error', msg: 'Buffer overflow blocked — pam_auth() stack canary triggered', source: 'kernel' },
  { time: '08:51:30', level: 'success', msg: 'MFA enrolment — frank@corp [FIDO2 resident key]', source: 'webauthn' },
];

const MFA_FACTORS = [
  {
    id: 'totp', icon: '🔑', name: 'TOTP / Authenticator app', desc: 'RFC 6238 · 6-digit · 30s window',
    tag: { label: 'Primary', cls: 'blue' },
    details: { 'Standard': 'RFC 6238', 'Algorithm': 'HMAC-SHA-256', 'Code length': '6 digits', 'Window': '30 seconds', 'Drift tolerance': '±1 window', 'Enrolled users': '847', 'Success rate': '99.4%' }
  },
  {
    id: 'fido2', icon: '🔐', name: 'Hardware token (FIDO2)', desc: 'WebAuthn · resident key · UV required',
    tag: { label: 'Active', cls: 'green' },
    details: { 'Standard': 'FIDO2 / WebAuthn', 'Attestation': 'Packed / TPM', 'User verification': 'Required', 'Resident key': 'Yes', 'Enrolled users': '312', 'Success rate': '99.9%', 'Phishing-resistant': 'Yes' }
  },
  {
    id: 'bio', icon: '👆', name: 'Biometric', desc: 'Platform authenticator · OS keychain',
    tag: { label: 'Active', cls: 'green' },
    details: { 'Methods': 'Fingerprint, Face ID', 'Storage': 'OS secure enclave', 'Template': 'Never leaves device', 'TPM-backed': 'Yes', 'Enrolled users': '204', 'Success rate': '98.7%', 'Fallback': 'PIN / TOTP' }
  },
  {
    id: 'sms', icon: '📱', name: 'SMS OTP', desc: 'Fallback only · SIM-swap risk',
    tag: { label: 'Fallback', cls: 'amber' },
    details: { 'Standard': 'RFC 4226 (HOTP)', 'Code length': '6 digits', 'Validity': '5 minutes', 'Risk': 'SIM-swap susceptible', 'Enrolled users': '89', 'Recommended': 'No — upgrade to TOTP', 'Usage': 'Fallback only' }
  }
];

const OS_DATA = {
  linux: {
    title: 'Linux (PAM) Integration',
    components: [
      { name: 'pam_sam.so', version: '2.4.1', status: 'Loaded' },
      { name: 'Kernel keyring', version: 'v5.15+', status: 'Active' },
      { name: 'NSS module', version: '2.3', status: 'Active' },
      { name: 'SELinux policy', version: 'enforcing', status: 'Enforcing' },
      { name: 'auditd', version: '3.1.2', status: 'Running' },
    ],
    toggles: [
      { name: 'Enforce MFA on sudo', desc: 'Require second factor for privilege escalation', on: true },
      { name: 'Stack canary', desc: 'Runtime buffer overflow detection via gcc -fstack-protector', on: true },
      { name: 'ASLR enforcement', desc: 'kernel.randomize_va_space = 2', on: true },
      { name: 'Trapdoor scan', desc: 'Periodic integrity check on auth libraries', on: false },
      { name: 'Audit logging', desc: 'Write all auth events to /var/log/auth.log', on: true },
    ],
    code: `# /etc/pam.d/common-auth
auth    required    pam_secureauth.so
auth    required    pam_sam.so mfa=required overflow_guard=enabled
auth    required    pam_unix.so try_first_pass

# Load module
$ modprobe pam_sam
$ systemctl enable secureauth-scanner
$ sysctl -w kernel.randomize_va_space=2`
  },
  macos: {
    title: 'macOS (SecItem) Integration',
    components: [
      { name: 'SecItemCopyMatching', version: 'macOS 13+', status: 'Active' },
      { name: 'Keychain Services', version: '2023', status: 'Active' },
      { name: 'TCC Framework', version: 'enforcing', status: 'Enforcing' },
      { name: 'Gatekeeper', version: 'v2', status: 'Active' },
      { name: 'XPC sandbox', version: 'current', status: 'Running' },
    ],
    toggles: [
      { name: 'Keychain MFA binding', desc: 'Bind auth tokens to secure keychain', on: true },
      { name: 'TouchID integration', desc: 'Use biometric as second factor', on: true },
      { name: 'System Integrity Protection', desc: 'Prevent auth module tampering', on: true },
      { name: 'App attestation', desc: 'Verify app identity before auth', on: false },
    ],
    code: `// SecureAuth macOS bridge
import Security
let query: [String: Any] = [
  kSecClass as String: kSecClassGenericPassword,
  kSecAttrAccount as String: "secureauth-mfa",
  kSecAttrAccessControl as String: SecAccessControlCreateWithFlags(
    nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    [.biometryCurrentSet, .privateKeyUsage], nil
  )!
]`
  },
  windows: {
    title: 'Windows (LSASS) Integration',
    components: [
      { name: 'LSA plugin (sam.dll)', version: '2.4.1', status: 'Loaded' },
      { name: 'Windows Hello', version: '22H2', status: 'Enrolled' },
      { name: 'Credential Manager', version: 'current', status: 'Active' },
      { name: 'NTLM', version: '—', status: 'Disabled' },
      { name: 'Kerberos KDC', version: 'RFC 4120', status: 'Running' },
    ],
    toggles: [
      { name: 'Windows Hello MFA', desc: 'PIN/biometric as second factor via LSASS', on: true },
      { name: 'NTLM disable', desc: 'Force Kerberos / modern auth only', on: true },
      { name: 'Credential Guard', desc: 'Virtualisation-based protection for secrets', on: true },
      { name: 'Smart Card enforcement', desc: 'Require smart card for privileged accounts', on: false },
    ],
    code: `// Register LSA auth package
NTSTATUS LsaApInitializePackage(
  ULONG AuthPackageId,
  PLSA_DISPATCH_TABLE LsaDispatchTable,
  ...
) {
  // Intercept and validate all auth requests
  // Enforce MFA challenge before token issue
  return STATUS_SUCCESS;
}`
  },
  bsd: {
    title: 'BSD (pam_krb5) Integration',
    components: [
      { name: 'pam_krb5', version: '4.11', status: 'Loaded' },
      { name: 'Kerberos realm', version: 'MIT 1.21', status: 'Active' },
      { name: 'pledge()', version: 'OpenBSD 5.9+', status: 'Enforced' },
      { name: 'doas policy', version: '6.3', status: 'Active' },
      { name: 'audit(4)', version: 'current', status: 'Running' },
    ],
    toggles: [
      { name: 'Kerberos MFA binding', desc: 'Add TOTP preauthentication to KDC', on: true },
      { name: 'pledge() sandboxing', desc: 'Restrict auth process syscalls', on: true },
      { name: 'Unveil restrictions', desc: 'Limit filesystem visibility for pam_sam', on: false },
      { name: 'doas audit trail', desc: 'Log all doas invocations', on: true },
    ],
    code: `# /etc/pam.d/system
auth    required    pam_krb5.so try_first_pass
auth    required    pam_sam.so mfa=totp

# /etc/doas.conf
permit persist keepenv :wheel
permit nopass root as root cmd reboot

$ rcctl enable secureauth
$ secureauth-config --mfa=totp --overflow-guard=on`
  }
};

const POLICY_FIELDS = [
  { key: 'max_attempts', label: 'MAX FAILED ATTEMPTS', type: 'number', val: 5, min: 1, max: 20 },
  { key: 'lockout_duration', label: 'LOCKOUT DURATION (seconds)', type: 'number', val: 300, min: 30, max: 3600 },
  { key: 'session_timeout', label: 'SESSION TIMEOUT (minutes)', type: 'number', val: 15, min: 1, max: 480 },
  { key: 'max_sessions', label: 'MAX CONCURRENT SESSIONS', type: 'number', val: 3, min: 1, max: 20 },
  { key: 'totp_window', label: 'TOTP DRIFT WINDOW (steps)', type: 'number', val: 1, min: 0, max: 3 },
  { key: 'min_password_len', label: 'MIN PASSWORD LENGTH', type: 'number', val: 16, min: 8, max: 128 },
];

const SESSIONS_DATA = [
  { user: 'alice@corp', ip: '10.0.0.11', mfa: 'TOTP', started: '09:12', id: 1 },
  { user: 'bob@corp', ip: '10.0.0.22', mfa: 'FIDO2', started: '08:55', id: 2 },
  { user: 'carol@corp', ip: '192.168.1.5', mfa: 'Biometric', started: '09:38', id: 3 },
];

/* ════════════════════════════════════════════════════
   STATE
════════════════════════════════════════════════════ */
let uptimeSeconds = 0;
let entropyInterval = null;
let simAttempts = 0;
let sessions = [...SESSIONS_DATA];
let allLogs = [...AUDIT_LOGS];
let currentOS = 'linux';
let currentMFA = null;

/* ════════════════════════════════════════════════════
   INIT
════════════════════════════════════════════════════ */
document.addEventListener('DOMContentLoaded', () => {
  startUptime();
  animateCounters();
  renderAuditLog(allLogs);
  renderThreats(THREATS_DATA);
  renderThreatSummary();
  renderAttackGrid();
  renderMFAFactors();
  renderMFABars();
  renderOSView('linux');
  renderPolicyForm();
  renderSessionTable();
  renderAttemptDots();
  buildSparkChart();
  startEntropyMeter();
  setupPipeline();
  setTimeout(animateShieldBars, 400);
  addLiveLogEntry();
});

/* ════════════════════════════════════════════════════
   NAVIGATION
════════════════════════════════════════════════════ */
const VIEW_TITLES = {
  overview: 'System Overview',
  threats: 'Threat Detection',
  audit: 'Audit Log',
  mfa: 'MFA Configuration',
  os: 'OS Integration',
  crypto: 'Cryptography',
  policy: 'Session Policy',
};

function switchView(id, el) {
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  document.getElementById('view-' + id).classList.add('active');
  if (el) el.classList.add('active');
  document.getElementById('view-title').textContent = VIEW_TITLES[id] || id;
}

/* ════════════════════════════════════════════════════
   UPTIME
════════════════════════════════════════════════════ */
function startUptime() {
  uptimeSeconds = 3600 * 14 + 23 * 60 + 11;
  setInterval(() => {
    uptimeSeconds++;
    const h = String(Math.floor(uptimeSeconds / 3600)).padStart(2, '0');
    const m = String(Math.floor((uptimeSeconds % 3600) / 60)).padStart(2, '0');
    const s = String(uptimeSeconds % 60).padStart(2, '0');
    const el = document.getElementById('uptime');
    if (el) el.textContent = `${h}:${m}:${s}`;
  }, 1000);
}

/* ════════════════════════════════════════════════════
   COUNTERS
════════════════════════════════════════════════════ */
function animateCounters() {
  document.querySelectorAll('.counter').forEach(el => {
    const target = parseInt(el.dataset.target, 10);
    const divisor = el.dataset.divisor ? parseInt(el.dataset.divisor, 10) : 1;
    let start = 0;
    const duration = 1200;
    const step = target / (duration / 16);
    const timer = setInterval(() => {
      start = Math.min(start + step, target);
      el.textContent = (start / divisor).toFixed(divisor > 1 ? 1 : 0);
      if (start >= target) clearInterval(timer);
    }, 16);
  });
}

/* ════════════════════════════════════════════════════
   SPARK CHART (canvas)
════════════════════════════════════════════════════ */
function buildSparkChart() {
  const canvas = document.getElementById('sparkChart');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const successData = [420, 510, 680, 740, 820, 1140, 1380, 1290, 1050, 880, 760, 640];
  const failData = [12, 8, 14, 6, 35, 47, 22, 18, 9, 11, 7, 5];
  const labels = ['21:00','22:00','23:00','00:00','01:00','02:00','03:00','04:00','05:00','06:00','07:00','08:00'];

  canvas.width = canvas.offsetWidth;
  canvas.height = 120;

  const w = canvas.width, h = canvas.height;
  const max = Math.max(...successData) * 1.15;
  const pad = { top: 10, right: 10, bottom: 22, left: 8 };
  const iw = w - pad.left - pad.right;
  const ih = h - pad.top - pad.bottom;

  const xPos = i => pad.left + (i / (successData.length - 1)) * iw;
  const yPos = (v, scale) => pad.top + ih - (v / scale) * ih;

  ctx.clearRect(0, 0, w, h);

  // Grid lines
  ctx.strokeStyle = 'rgba(255,255,255,0.05)';
  ctx.lineWidth = 0.5;
  for (let i = 0; i <= 4; i++) {
    const y = pad.top + (ih / 4) * i;
    ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(w - pad.right, y); ctx.stroke();
  }

  // Success area fill
  const grad = ctx.createLinearGradient(0, 0, 0, h);
  grad.addColorStop(0, 'rgba(77,143,255,0.25)');
  grad.addColorStop(1, 'rgba(77,143,255,0)');
  ctx.beginPath();
  ctx.moveTo(xPos(0), yPos(successData[0], max));
  successData.forEach((v, i) => { if (i > 0) ctx.lineTo(xPos(i), yPos(v, max)); });
  ctx.lineTo(xPos(successData.length - 1), h - pad.bottom);
  ctx.lineTo(xPos(0), h - pad.bottom);
  ctx.closePath();
  ctx.fillStyle = grad;
  ctx.fill();

  // Success line
  ctx.beginPath();
  ctx.moveTo(xPos(0), yPos(successData[0], max));
  successData.forEach((v, i) => { if (i > 0) ctx.lineTo(xPos(i), yPos(v, max)); });
  ctx.strokeStyle = '#4d8fff';
  ctx.lineWidth = 1.5;
  ctx.stroke();

  // Fail bars
  const barW = iw / successData.length * 0.35;
  failData.forEach((v, i) => {
    const bh = (v / Math.max(...failData)) * 30;
    ctx.fillStyle = 'rgba(240,82,82,0.5)';
    ctx.fillRect(xPos(i) - barW / 2, h - pad.bottom - bh, barW, bh);
  });

  // x-axis labels
  ctx.fillStyle = 'rgba(255,255,255,0.25)';
  ctx.font = '9px IBM Plex Mono';
  ctx.textAlign = 'center';
  labels.forEach((l, i) => {
    if (i % 2 === 0) ctx.fillText(l, xPos(i), h - 4);
  });
}

/* ════════════════════════════════════════════════════
   SHIELD BARS ANIMATION
════════════════════════════════════════════════════ */
function animateShieldBars() {
  document.querySelectorAll('.shield-fill').forEach(el => {
    const w = el.style.getPropertyValue('--w');
    el.style.width = '0%';
    requestAnimationFrame(() => {
      requestAnimationFrame(() => { el.style.width = w; });
    });
  });
}

/* ════════════════════════════════════════════════════
   PIPELINE TOOLTIPS
════════════════════════════════════════════════════ */
function setupPipeline() {
  const tooltip = document.getElementById('pipe-tooltip');
  document.querySelectorAll('.pipe-step').forEach(step => {
    step.addEventListener('mouseenter', () => {
      if (tooltip) tooltip.textContent = step.dataset.tip || '';
    });
    step.addEventListener('mouseleave', () => {
      if (tooltip) tooltip.textContent = '';
    });
  });
}

/* ════════════════════════════════════════════════════
   AUDIT LOG
════════════════════════════════════════════════════ */
function renderAuditLog(logs) {
  const container = document.getElementById('audit-log-container');
  if (!container) return;
  container.innerHTML = logs.map(log => `
    <div class="log-entry" data-level="${log.level}">
      <div class="log-indicator ${log.level}"></div>
      <span class="log-time">${log.time}</span>
      <span class="log-level"><span class="tag ${levelClass(log.level)} small">${log.level.toUpperCase()}</span></span>
      <span class="log-msg">${log.msg}</span>
      <span class="log-source">${log.source}</span>
    </div>
  `).join('');
}

function levelClass(l) {
  return { success: 'green', error: 'red', warning: 'amber', info: 'blue' }[l] || 'gray';
}

function filterLogs(q) {
  const filtered = allLogs.filter(l => l.msg.toLowerCase().includes(q.toLowerCase()) || l.source.includes(q));
  renderAuditLog(filtered);
}

function filterLogsByLevel(level) {
  const filtered = level === 'all' ? allLogs : allLogs.filter(l => l.level === level);
  renderAuditLog(filtered);
}

function exportLogs() {
  const csv = ['Time,Level,Message,Source', ...allLogs.map(l => `${l.time},${l.level},"${l.msg}",${l.source}`)].join('\n');
  download('audit-log.csv', csv);
  showToast('Audit log exported', 'success');
}

function addLiveLogEntry() {
  const msgs = [
    { level: 'success', msg: 'MFA success — user@corp [TOTP]', source: 'pam_sam' },
    { level: 'info', msg: 'Stack canary verified — pam_auth()', source: 'kernel' },
    { level: 'success', msg: 'Session token renewed — user@corp', source: 'session' },
  ];
  setInterval(() => {
    const now = new Date();
    const t = `${String(now.getHours()).padStart(2,'0')}:${String(now.getMinutes()).padStart(2,'0')}:${String(now.getSeconds()).padStart(2,'0')}`;
    const m = msgs[Math.floor(Math.random() * msgs.length)];
    const entry = { time: t, ...m };
    allLogs.unshift(entry);
    if (allLogs.length > 50) allLogs.pop();
    const filterQ = document.getElementById('log-filter')?.value || '';
    const filterLevel = document.getElementById('log-level')?.value || 'all';
    let filtered = allLogs;
    if (filterQ) filtered = filtered.filter(l => l.msg.includes(filterQ));
    if (filterLevel !== 'all') filtered = filtered.filter(l => l.level === filterLevel);
    renderAuditLog(filtered);
  }, 8000);
}

/* ════════════════════════════════════════════════════
   THREATS
════════════════════════════════════════════════════ */
function renderThreats(data) {
  const tbody = document.getElementById('threat-tbody');
  if (!tbody) return;
  tbody.innerHTML = data.map(t => `
    <tr>
      <td style="font-family:var(--font-mono)">${t.time}</td>
      <td><span class="tag ${typeClass(t.type)} small">${t.type}</span></td>
      <td style="font-family:var(--font-mono);font-size:12px">${t.src}</td>
      <td style="font-family:var(--font-mono);font-size:12px;color:var(--text2)">${t.target}</td>
      <td><span class="tag ${sevClass(t.severity)} small">${t.severity}</span></td>
      <td><span class="tag ${statusClass(t.status)} small">${t.status}</span></td>
      <td><button class="btn-outline small" onclick="reviewThreat('${t.src}')">Review</button></td>
    </tr>
  `).join('');
}

function typeClass(t) { return { overflow: 'red', brute: 'amber', trapdoor: 'blue', replay: 'gray' }[t] || 'gray'; }
function sevClass(s) { return { high: 'red', medium: 'amber', low: 'blue' }[s] || 'gray'; }
function statusClass(s) { return { blocked: 'green', review: 'amber', cleared: 'gray' }[s] || 'gray'; }

function filterThreats(type) {
  const filtered = type === 'all' ? THREATS_DATA : THREATS_DATA.filter(t => t.type === type);
  renderThreats(filtered);
}

function reviewThreat(src) { showToast(`Threat from ${src} sent to review queue`, 'info'); }

function clearThreats() {
  document.getElementById('threat-tbody').innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--text3);padding:24px;font-family:var(--font-mono)">No active threats</td></tr>`;
  showToast('Threat queue cleared', 'success');
}

function renderThreatSummary() {
  const container = document.getElementById('threat-summary');
  if (!container) return;
  const summary = [
    { count: 12, label: 'Buffer Overflows', sub: 'All blocked', color: 'var(--red)' },
    { count: 35, label: 'Brute-force', sub: '3 active blocks', color: 'var(--amber)' },
    { count: 2, label: 'Trapdoor patterns', sub: '1 under review', color: 'var(--accent)' },
    { count: 1, label: 'Replay attacks', sub: 'All blocked', color: 'var(--gray)' },
  ];
  container.innerHTML = summary.map(s => `
    <div class="threat-summary-item">
      <div class="tsumm-count" style="color:${s.color}">${s.count}</div>
      <div><div class="tsumm-label">${s.label}</div><div class="tsumm-sub">${s.sub}</div></div>
    </div>
  `).join('');
}

function renderAttackGrid() {
  const grid = document.getElementById('attack-grid');
  if (!grid) return;
  const hours = 24, cols = 8;
  const intensities = Array.from({ length: hours * cols }, () => Math.random());
  grid.innerHTML = intensities.map((v, i) => {
    const opacity = 0.05 + v * 0.95;
    const hue = v > 0.8 ? '#f05252' : v > 0.5 ? '#f59e0b' : v > 0.2 ? '#4d8fff' : 'rgba(255,255,255,0.08)';
    return `<div class="attack-cell" style="background:${hue};opacity:${opacity.toFixed(2)}" title="Hour ${Math.floor(i/cols)} block ${i%cols}: ${(v*10).toFixed(1)} events"></div>`;
  }).join('');
}

/* ════════════════════════════════════════════════════
   MFA
════════════════════════════════════════════════════ */
function renderMFAFactors() {
  const container = document.getElementById('mfa-factors');
  if (!container) return;
  container.innerHTML = MFA_FACTORS.map(f => `
    <div class="mfa-factor-item" id="mfa-${f.id}" onclick="selectMFA('${f.id}')">
      <div class="mfa-factor-icon">${f.icon}</div>
      <div style="flex:1">
        <div class="mfa-factor-name">${f.name}</div>
        <div class="mfa-factor-desc">${f.desc}</div>
      </div>
      <div class="mfa-factor-info"><span class="tag ${f.tag.cls}">${f.tag.label}</span></div>
    </div>
  `).join('');
}

function selectMFA(id) {
  document.querySelectorAll('.mfa-factor-item').forEach(el => el.classList.remove('active'));
  document.getElementById('mfa-' + id)?.classList.add('active');
  const f = MFA_FACTORS.find(m => m.id === id);
  if (!f) return;
  const detail = document.getElementById('mfa-detail-content');
  if (!detail) return;
  detail.innerHTML = `
    <div style="font-size:22px;margin-bottom:12px">${f.icon}</div>
    <div style="font-family:var(--font-display);font-weight:700;font-size:16px;margin-bottom:4px">${f.name}</div>
    <div style="font-size:12px;color:var(--text3);font-family:var(--font-mono);margin-bottom:16px">${f.desc}</div>
    ${Object.entries(f.details).map(([k, v]) => `
      <div class="mfa-detail-row">
        <span class="mfa-detail-key">${k}</span>
        <span class="mfa-detail-val">${v}</span>
      </div>
    `).join('')}
  `;
  currentMFA = id;
}

function renderMFABars() {
  const container = document.getElementById('mfa-bars');
  if (!container) return;
  const data = [
    { label: 'TOTP app', pct: 62, cls: 'blue' },
    { label: 'FIDO2 hardware', pct: 19, cls: 'green' },
    { label: 'Biometric', pct: 13, cls: '' },
    { label: 'SMS OTP', pct: 6, cls: 'amber' },
  ];
  container.innerHTML = data.map(d => `
    <div class="mfa-bar-row">
      <div class="mfa-bar-label">${d.label}</div>
      <div class="mfa-bar-track"><div class="mfa-bar-fill" style="width:${d.pct}%;background:${d.cls === 'blue' ? 'var(--accent)' : d.cls === 'green' ? 'var(--green)' : d.cls === 'amber' ? 'var(--amber)' : '#534AB7'}"></div></div>
      <div class="mfa-bar-pct">${d.pct}%</div>
    </div>
  `).join('');
}

/* ════════════════════════════════════════════════════
   OS INTEGRATION
════════════════════════════════════════════════════ */
function renderOSView(os) {
  currentOS = os;
  const data = OS_DATA[os];
  if (!data) return;

  document.getElementById('os-card-title').textContent = data.title;

  const tbody = document.getElementById('os-tbody');
  tbody.innerHTML = data.components.map(c => `
    <tr>
      <td style="font-family:var(--font-mono)">${c.name}</td>
      <td style="font-family:var(--font-mono);font-size:12px;color:var(--text2)">${c.version}</td>
      <td><span class="tag green small">${c.status}</span></td>
      <td><button class="btn-outline small" onclick="showToast('${c.name} reloaded', 'success')">Reload</button></td>
    </tr>
  `).join('');

  const toggleList = document.getElementById('os-toggles');
  toggleList.innerHTML = data.toggles.map(t => `
    <div class="toggle-item">
      <div>
        <div class="toggle-text-name">${t.name}</div>
        <div class="toggle-text-desc">${t.desc}</div>
      </div>
      <label class="switch">
        <input type="checkbox" ${t.on ? 'checked' : ''} onchange="toggleChanged('${t.name}', this.checked)">
        <span class="switch-slider"></span>
      </label>
    </div>
  `).join('');

  document.getElementById('os-code').textContent = data.code;
}

function selectOS(os, el) {
  document.querySelectorAll('.os-tab').forEach(t => t.classList.remove('active'));
  el.classList.add('active');
  renderOSView(os);
}

function toggleChanged(name, on) {
  showToast(`${name}: ${on ? 'enabled' : 'disabled'}`, on ? 'success' : 'info');
}

/* ════════════════════════════════════════════════════
   CRYPTO
════════════════════════════════════════════════════ */
function rotateKey(type) {
  showToast(`Key rotation initiated — ${type}`, 'info');
  setTimeout(() => showToast(`${type} key rotated successfully`, 'success'), 1500);
}

function startEntropyMeter() {
  const fill = document.getElementById('entropy-fill');
  const val = document.getElementById('entropy-val');
  function update() {
    const pct = 75 + Math.random() * 20;
    const bits = Math.floor(3000 + Math.random() * 1000);
    if (fill) fill.style.width = pct.toFixed(1) + '%';
    if (val) val.textContent = bits + ' bits';
  }
  update();
  setInterval(update, 2000);
}

/* ════════════════════════════════════════════════════
   POLICY
════════════════════════════════════════════════════ */
function renderPolicyForm() {
  const container = document.getElementById('policy-form');
  if (!container) return;
  container.innerHTML = POLICY_FIELDS.map(f => `
    <div class="policy-field">
      <label class="policy-label">${f.label}</label>
      <input class="policy-input" type="${f.type}" value="${f.val}" min="${f.min}" max="${f.max}"
        onchange="updatePolicy('${f.key}', this.value)">
    </div>
  `).join('') + `
    <div style="margin-top:8px;display:flex;gap:8px">
      <button class="btn-primary" onclick="savePolicy()">Save policy</button>
      <button class="btn-outline" onclick="resetPolicy()">Reset defaults</button>
    </div>
    <div class="toggle-item" style="border-top:1px solid var(--border);padding-top:12px;margin-top:8px">
      <div><div class="toggle-text-name">Geo-anomaly detection</div><div class="toggle-text-desc">Flag impossible-travel logins</div></div>
      <label class="switch"><input type="checkbox" onchange="toggleChanged('Geo-anomaly detection', this.checked)"><span class="switch-slider"></span></label>
    </div>
    <div class="toggle-item">
      <div><div class="toggle-text-name">Privileged session recording</div><div class="toggle-text-desc">Record all root/admin sessions</div></div>
      <label class="switch"><input type="checkbox" checked onchange="toggleChanged('Session recording', this.checked)"><span class="switch-slider"></span></label>
    </div>
  `;
}

function updatePolicy(key, val) { /* stored in-memory */ }
function savePolicy() { showToast('Policy saved and applied', 'success'); }
function resetPolicy() {
  renderPolicyForm();
  showToast('Policy reset to defaults', 'info');
}

/* ════════════════════════════════════════════════════
   LOCKOUT SIMULATION
════════════════════════════════════════════════════ */
function renderAttemptDots() {
  const container = document.getElementById('attempt-dots');
  if (!container) return;
  container.innerHTML = Array.from({ length: 5 }, (_, i) => `<div class="attempt-dot" id="dot-${i}"></div>`).join('');
}

function simLogin(success) {
  const status = document.getElementById('lockout-status');
  const msg = document.getElementById('lockout-msg');

  if (simAttempts >= 5) return;

  if (success) {
    simAttempts = 0;
    renderAttemptDots();
    if (status) status.textContent = '0 / 5 attempts';
    if (msg) msg.textContent = '';
    showToast('Login successful — session started', 'success');
    return;
  }

  const dot = document.getElementById('dot-' + simAttempts);
  if (dot) dot.classList.add('fail');
  simAttempts++;

  if (status) status.textContent = `${simAttempts} / 5 attempts`;

  if (simAttempts >= 5) {
    if (msg) msg.textContent = 'Account locked — too many failed attempts. Unlock in 5 minutes.';
    showToast('Account locked after 5 failed attempts', 'error');
  }
}

function resetSim() {
  simAttempts = 0;
  renderAttemptDots();
  document.getElementById('lockout-status').textContent = '0 / 5 attempts';
  document.getElementById('lockout-msg').textContent = '';
}

/* ════════════════════════════════════════════════════
   SESSIONS
════════════════════════════════════════════════════ */
function renderSessionTable() {
  const tbody = document.getElementById('session-tbody');
  if (!tbody) return;
  tbody.innerHTML = sessions.map(s => `
    <tr>
      <td>${s.user}</td>
      <td style="font-family:var(--font-mono);font-size:12px">${s.ip}</td>
      <td><span class="tag green small">${s.mfa}</span></td>
      <td style="font-family:var(--font-mono);font-size:12px">${s.started}</td>
      <td><button class="btn-outline small" onclick="revokeSession(${s.id})">Revoke</button></td>
    </tr>
  `).join('');
}

function revokeSession(id) {
  sessions = sessions.filter(s => s.id !== id);
  renderSessionTable();
  showToast('Session revoked', 'success');
}

/* ════════════════════════════════════════════════════
   SEARCH
════════════════════════════════════════════════════ */
function globalSearch(q) {
  if (!q) return;
  if (q.length < 2) return;
  // Highlight search in audit log
  const filtered = allLogs.filter(l =>
    l.msg.toLowerCase().includes(q.toLowerCase()) ||
    l.source.toLowerCase().includes(q.toLowerCase())
  );
  // Switch to audit view if matches found
  if (filtered.length && document.getElementById('view-audit').classList.contains('active')) {
    renderAuditLog(filtered);
  }
}

/* ════════════════════════════════════════════════════
   ACTIONS
════════════════════════════════════════════════════ */
function runScan() {
  showToast('Full integrity scan initiated...', 'info');
  let pct = 0;
  const interval = setInterval(() => {
    pct += 10 + Math.floor(Math.random() * 15);
    if (pct >= 100) {
      clearInterval(interval);
      showToast('Scan complete — 247 libraries verified clean', 'success');
    }
  }, 400);
}

function exportReport() {
  showToast('Generating audit report...', 'info');
  setTimeout(() => showToast('Report exported: secureauth-report.pdf', 'success'), 1200);
}

/* ════════════════════════════════════════════════════
   TOAST
════════════════════════════════════════════════════ */
function showToast(msg, type = 'info') {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const icons = { success: '✓', error: '✕', info: 'ℹ', warning: '⚠' };
  const colors = { success: 'var(--green)', error: 'var(--red)', info: 'var(--accent)', warning: 'var(--amber)' };
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.innerHTML = `<span style="color:${colors[type]};font-weight:600">${icons[type]}</span><span>${msg}</span>`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(20px)';
    toast.style.transition = 'all 0.3s';
    setTimeout(() => toast.remove(), 300);
  }, 3000);
}

/* ════════════════════════════════════════════════════
   UTILITIES
════════════════════════════════════════════════════ */
function download(filename, text) {
  const a = document.createElement('a');
  a.href = 'data:text/csv;charset=utf-8,' + encodeURIComponent(text);
  a.download = filename;
  a.click();
}
