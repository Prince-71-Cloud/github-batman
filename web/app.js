/* GitHub-Batman web UI. No dependencies. All repo-controlled text is rendered with textContent only. */
'use strict';

// ---------------------------------------------------------------- helpers
const $ = (sel, root = document) => root.querySelector(sel);
const SEV = ['critical', 'high', 'medium', 'low'];
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const CONF_RANK = { high: 0, medium: 1, low: 2 };
const TOOL_ORDER = ['gitleaks', 'trufflehog', 'semgrep', 'trivy', 'codeql', 'ggshield'];
const TOOL_STATUS = { ok: 'ok', 'not-installed': 'muted', blocked: 'warn', skipped: 'warn', error: 'bad', timeout: 'bad' };
const DEAD = new Set(['takeover-candidate', 'dead-domain', 'dead-subdomain']);
const VERDICT = {
  'takeover-candidate': ['takeover candidate', 'critical'], 'dead-domain': ['dead domain', 'high'], 'dead-subdomain': ['dead subdomain', 'medium'],
  'no-address': ['no address', 'muted'], unknown: ['unknown', 'warn'], unchecked: ['not checked', 'muted'], internal: ['internal', 'muted'], alive: ['alive', 'ok'],
};
const SRC_LABEL = { reflog: 'reflog only', dangling: 'dangling', 'force-push': 'force-pushed over', 'deleted branch': 'deleted branch',
  'overwritten push': 'overwritten push', 'supplied SHA': 'supplied SHA', unfetchable: 'hash only (not fetchable)', lost: 'lost' };
function csvCell(v) {
  let t = String(v == null ? '' : v);
  if (/^[=+\-@\t\r]/.test(t)) t = "'" + t;            // spreadsheet formula injection
  return '"' + t.replace(/"/g, '""') + '"';
}
function downloadCsv(name, header, rows) {
  const text = [header, ...rows].map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
  const a = h('a', { download: name, href: '#' });
  a.setAttribute('href', URL.createObjectURL(new Blob([text], { type: 'text/csv' })));
  document.body.appendChild(a); a.click(); a.remove();
}

/** Safe element builder: strings become text nodes, never HTML. */
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'href') el.setAttribute('href', safeUrl(v));
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, String(v));
  }
  const add = (x) => {
    if (x == null || x === false) return;
    if (Array.isArray(x)) x.forEach(add);
    else if (x instanceof Node) el.appendChild(x);
    else el.appendChild(document.createTextNode(String(x)));
  };
  kids.forEach(add);
  return el;
}
function safeUrl(u) {
  const s = String(u);
  if (/^(https?:\/\/|\/api\/|#|blob:)/i.test(s)) return s;
  return '#';
}
function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
function toast(msg, kind) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast ' + (kind || '');
  t.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.hidden = true; }, kind === 'bad' ? 7000 : 3500);
}
async function api(method, path, body) {
  const opt = { method, credentials: 'same-origin', headers: {} };
  if (body !== undefined) {
    opt.headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  const r = await fetch('/api' + path, opt);
  let data = null;
  try { data = await r.json(); } catch (_) { /* non-JSON */ }
  if (!r.ok) throw new Error((data && data.error) || ('HTTP ' + r.status));
  return data;
}
function fmtBytes(n) {
  if (!n) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB']; let i = 0, f = n;
  while (f >= 1024 && i < u.length - 1) { f /= 1024; i++; }
  return (i ? f.toFixed(1) : String(f)) + ' ' + u[i];
}
/** Button that needs a second click within 4 s before it acts. */
function armedButton(label, armedLabel, cls, action) {
  let armed = false, t = null;
  const b = h('button', { class: 'btn small ' + cls, type: 'button', onclick: async () => {
    if (!armed) { armed = true; b.textContent = armedLabel; t = setTimeout(() => { armed = false; b.textContent = label; }, 4000); return; }
    clearTimeout(t); armed = false; b.textContent = label; b.disabled = true;
    try { await action(); } catch (e) { toast(e.message, 'bad'); }
    b.disabled = b.dataset.done === '1';        // an action can mark the button as used up
  } }, label);
  return b;
}
function fmtTime(ts) { return ts ? new Date(ts * 1000).toLocaleString() : ''; }
function fmtDur(a, b) {
  if (!a) return '';
  const s = Math.max(0, Math.round((b || Date.now() / 1000) - a));
  return s >= 60 ? Math.floor(s / 60) + 'm ' + (s % 60) + 's' : s + 's';
}
function badge(text, cls) { return h('span', { class: 'badge ' + (cls || '') }, text); }
function short(sha) { return sha ? String(sha).slice(0, 12) : ''; }
function slug(t) { return t.toLowerCase().replace(/[^\w\- ]+/g, '').trim().replace(/ +/g, '-'); }
async function copyText(text, what) {
  try { await navigator.clipboard.writeText(text); toast((what || 'Text') + ' copied', 'ok'); }
  catch (_) { toast('Copy failed: select the text manually', 'bad'); }
}

/** **bold** and `code` only. Returns an array of nodes. */
function inline(text) {
  const out = [];
  const rx = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)\s]+\)|\*[^*\s][^*]*\*)/g;
  let last = 0, m;
  while ((m = rx.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const t = m[0];
    if (t.startsWith('**')) out.push(h('strong', {}, t.slice(2, -2)));
    else if (t.startsWith('`')) out.push(h('code', { class: 'in' }, t.slice(1, -1)));
    else if (t.startsWith('[')) {
      const mm = /^\[([^\]]+)\]\(([^)\s]+)\)$/.exec(t);
      const url = mm[2];
      if (/^https?:\/\//i.test(url)) out.push(h('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, mm[1]));
      else if (url.startsWith('#')) out.push(h('a', { href: '#', onclick: (e) => { e.preventDefault(); const el = document.getElementById('md-' + url.slice(1)); if (el) el.scrollIntoView(); } }, mm[1]));
      else out.push(mm[1]);
    } else out.push(h('em', {}, t.slice(1, -1)));
    last = m.index + t.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

/** Small markdown renderer (headings, paragraphs, lists, tables, code fences, quotes, hr). DOM-only. */
function renderMarkdown(md) {
  const root = h('div', { class: 'md' });
  const lines = md.replace(/\r\n/g, '\n').split('\n');
  let i = 0;
  const isTableSep = (l) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(l || '');
  const cells = (l) => l.trim().replace(/^\||\|$/g, '').split('|').map((c) => c.trim());
  while (i < lines.length) {
    const line = lines[i];
    if (/^```/.test(line)) {
      const buf = []; i++;
      while (i < lines.length && !/^```/.test(lines[i])) buf.push(lines[i++]);
      i++;
      root.appendChild(h('pre', { class: 'code' }, buf.join('\n')));
    } else if (/^#{1,6}\s/.test(line)) {
      const lvl = /^#+/.exec(line)[0].length, text = line.replace(/^#+\s*/, '');
      root.appendChild(h('h' + lvl, { id: 'md-' + slug(text.replace(/[`*]/g, '')) }, inline(text))); i++;
    } else if (/^\s*(---|\*\*\*)\s*$/.test(line)) { root.appendChild(h('hr')); i++; }
    else if (line.includes('|') && isTableSep(lines[i + 1])) {
      const head = cells(line); i += 2;
      const rows = [];
      while (i < lines.length && lines[i].includes('|') && lines[i].trim()) rows.push(cells(lines[i++]));
      root.appendChild(h('div', { class: 'tablewrap' }, h('table', {},
        h('thead', {}, h('tr', {}, head.map((c) => h('th', {}, inline(c))))),
        h('tbody', {}, rows.map((r) => h('tr', {}, r.map((c) => h('td', {}, inline(c)))))))));
    } else if (/^\s*([-*]|\d+\.)\s+/.test(line)) {
      const ordered = /^\s*\d+\./.test(line);
      const list = h(ordered ? 'ol' : 'ul');
      while (i < lines.length && /^\s*([-*]|\d+\.)\s+/.test(lines[i])) {
        let t = lines[i].replace(/^\s*([-*]|\d+\.)\s+/, ''); i++;
        while (i < lines.length && /^\s{2,}\S/.test(lines[i]) && !/^\s*([-*]|\d+\.)\s+/.test(lines[i])) t += ' ' + lines[i++].trim();
        list.appendChild(h('li', {}, inline(t)));
      }
      root.appendChild(list);
    } else if (/^>\s?/.test(line)) {
      const buf = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) buf.push(lines[i++].replace(/^>\s?/, ''));
      root.appendChild(h('blockquote', {}, inline(buf.join(' '))));
    } else if (!line.trim()) i++;
    else {
      const buf = [line]; i++;
      while (i < lines.length && lines[i].trim() && !/^(#{1,6}\s|```|>\s?|\s*([-*]|\d+\.)\s+)/.test(lines[i]) && !(lines[i].includes('|') && isTableSep(lines[i + 1]))) buf.push(lines[i++]);
      root.appendChild(h('p', {}, inline(buf.join(' '))));
    }
  }
  return root;
}

// ---------------------------------------------------------------- state / routing
const S = { doctor: null, timers: [], theme: 'dark' };
function stopTimers() { S.timers.forEach(clearInterval); S.timers = []; }
function setNav(name) { document.querySelectorAll('.side a').forEach((a) => a.classList.toggle('on', a.dataset.nav === name)); }
const view = () => $('#view');

function route() {
  stopTimers();
  const hash = location.hash || '#/new';
  const parts = hash.replace(/^#\//, '').split('/');
  const v = clear(view());
  try {
    if (parts[0] === 'new') { setNav('new'); renderNew(v); }
    else if (parts[0] === 'jobs') { setNav('jobs'); renderJobs(v); }
    else if (parts[0] === 'job' && parts[1]) { setNav('jobs'); renderJob(v, parts[1]); }
    else if (parts[0] === 'rules') { setNav('rules'); renderRules(v); }
    else if (parts[0] === 'manual') { setNav('manual'); renderManual(v); }
    else { location.hash = '#/new'; }
  } catch (e) { v.appendChild(h('p', { class: 'err' }, 'UI error: ' + e.message)); }
  window.scrollTo(0, 0);
}

async function loadDoctor() {
  try { S.doctor = await api('GET', '/doctor'); } catch (e) { S.doctor = null; }
  const env = clear($('#env'));
  const d = S.doctor;
  if (!d) { env.appendChild(badge('server unreachable', 'bad')); return; }
  env.appendChild(badge(d.git ? 'git ' + d.git : 'git missing', d.git ? 'ok' : 'bad'));
  env.appendChild(badge(d.session_token ? 'token: session' : d.env_token ? 'token: env' : 'no GitHub token', d.session_token || d.env_token ? 'ok' : 'warn'));
  const tl = Object.values(d.tools || {});
  env.appendChild(badge(tl.filter((t) => t.installed).length + '/' + tl.length + ' extra scanners', 'muted'));
  env.appendChild(badge('scanner ' + (d.scanner_version || '?'), 'muted'));
}

// ---------------------------------------------------------------- extra scanners (form)
function toolsSection() {
  const info = (S.doctor && S.doctor.tools) || {};
  const names = TOOL_ORDER.filter((n) => info[n]);
  const boxes = {};
  const consent = h('input', { type: 'checkbox', id: 'tc-consent' });
  const semgrepCfg = h('input', { type: 'text', id: 'tc-semgrep', placeholder: 'p/security-audit,p/owasp-top-ten,p/secrets (default)', spellcheck: 'false' });
  const timeout = h('input', { type: 'number', id: 'tc-timeout', min: '30', max: '7200', placeholder: '900' });
  const noGate = h('input', { type: 'checkbox', id: 'tc-nogate' });
  const rows = names.map((n) => {
    const t = info[n];
    const usable = t.installed && !(n === 'ggshield' && !(S.doctor && S.doctor.gitguardian_key));
    const cb = h('input', { type: 'checkbox', id: 't-' + n, disabled: !usable, checked: usable && !t.gated });
    boxes[n] = cb;
    const state = !t.installed ? badge('not installed', 'muted') : (n === 'ggshield' && !(S.doctor && S.doctor.gitguardian_key) ? badge('GITGUARDIAN_API_KEY not set on the server', 'warn') : badge('v' + (t.version || '?'), 'ok'));
    return h('div', { class: 'toolrow' },
      h('div', { class: 'check' }, cb, h('label', { for: 't-' + n }, h('strong', {}, t.label), ' ', state, ' ', t.gated ? badge(n === 'ggshield' ? 'third party' : 'opt-in', 'warn') : null,
        h('div', { class: 'muted small' }, t.what + ' · ' + (t.scope === 'history' ? 'all history' : 'current tree (HEAD) only')))),
      !t.installed ? h('div', { class: 'muted small mono toolinstall' }, 'Install: ' + t.install) : null,
      n === 'ggshield' && t.installed ? h('div', { class: 'check warnbox' }, consent, h('label', { for: 'tc-consent' },
        'I accept that ggshield uploads the scanned content to GitGuardian, a third party, whose service also validates the secrets it finds. (This overrides the usual "nothing leaves this machine / no live credential checks" rule for this scan.)')) : null,
      n === 'codeql' && t.installed ? h('div', { class: 'muted small' }, 'CodeQL’s licence allows free use on open-source code and for research; analysing private code needs GitHub Advanced Security. Only languages that need no build are analysed.') : null);
  });
  const node = h('details', { class: 'adv', open: true }, h('summary', {}, 'Extra scanners (optional)'),
    h('p', { class: 'small muted' }, 'Run other security tools over the same repository and merge their findings into the report. Each runs with its own config, a private home folder and no tokens; the repository cannot allowlist itself. Tools that read only the current tree do not see history.'),
    names.length ? rows : h('p', { class: 'muted' }, 'The server could not report which scanners are installed.'),
    h('div', { class: 'cols2' },
      h('div', { class: 'field' }, h('label', { for: 'tc-semgrep' }, 'Semgrep rulesets'), semgrepCfg, h('div', { class: 'hint' }, 'Registry names only; needs network access to semgrep.dev.')),
      h('div', { class: 'field' }, h('label', { for: 'tc-timeout' }, 'Time limit per scanner (seconds)'), timeout)),
    h('div', { class: 'check' }, noGate, h('label', { for: 'tc-nogate' }, 'Do not let other scanners’ findings affect the pass/fail gate')));
  const options = () => {
    const chosen = names.filter((n) => boxes[n].checked && !boxes[n].disabled);
    return { tools: chosen, allow_third_party_upload: consent.checked, semgrep_config: semgrepCfg.value.trim(), tool_timeout: timeout.value ? Number(timeout.value) : null, no_gate_tools: noGate.checked };
  };
  return { node, options };
}

// ---------------------------------------------------------------- new scan
function renderNew(v) {
  v.appendChild(h('h2', {}, 'New scan'));
  const err = h('p', { class: 'err', role: 'alert' });
  const target = h('input', { type: 'text', id: 'f-target', placeholder: 'owner/name, https://github.com/owner/name, or /path/to/local/clone', autocomplete: 'off', spellcheck: 'false' });
  const authBox = h('input', { type: 'checkbox', id: 'f-auth' });
  const authBy = h('input', { type: 'text', id: 'f-authby', placeholder: 'e.g. "I own this repo" or "Client audit, SOW #123"', maxlength: '200' });
  const token = h('input', { type: 'password', id: 'f-token', autocomplete: 'off', placeholder: 'ghp_... (optional, kept in memory only)' });
  const remember = h('input', { type: 'checkbox', id: 'f-remember' });
  const opt = (id, label, checked, hint) => {
    const cb = h('input', { type: 'checkbox', id, checked: checked });
    return { cb, node: h('div', { class: 'check' }, cb, h('label', { for: id }, label, hint ? h('span', { class: 'muted small' }, ' ' + hint) : null)) };
  };
  const oRecover = opt('o-recover', 'Recover force-pushed / deleted-branch commits from GitHub', true, '(needs network; a token is strongly recommended)');
  const oFsck = opt('o-fsck', 'Check unreachable objects and reflog', true, '(local clones only)');
  const oEnt = opt('o-ent', 'Include the generic high-entropy rule', true, '(more coverage, more noise)');
  const oDom = opt('o-dom', 'Check domains found in the code with DNS (dead and dangling ones)', true, '(sends DNS lookups only; nothing at those hosts is contacted)');
  const oGh = opt('o-gh', 'Use my `gh auth token` if no token is set', false);
  const failOn = h('select', { id: 'o-fail' }, ['high', 'critical', 'medium', 'low', 'never'].map((x) => h('option', { value: x }, x)));
  const minSev = h('select', { id: 'o-min' }, ['low', 'medium', 'high', 'critical'].map((x) => h('option', { value: x }, x)));
  const maxC = h('input', { type: 'number', id: 'o-max', min: '1', placeholder: 'all history' });
  const ghRepo = h('input', { type: 'text', id: 'o-ghrepo', placeholder: 'owner/name (only if the remote is not github.com)' });
  const shas = h('textarea', { id: 'o-shas', placeholder: 'One full 40-character commit SHA per line (e.g. from GH Archive)', spellcheck: 'false' });
  const skips = h('textarea', { id: 'o-skips', placeholder: 'One glob per line, e.g. vendor/**', spellcheck: 'false' });
  const saveClone = h('input', { type: 'text', id: 'o-save', placeholder: 'e.g. ~/batman-clones (empty: the clone is deleted after the scan)', autocomplete: 'off', spellcheck: 'false' });
  const start = h('button', { class: 'btn primary', type: 'submit' }, 'Start scan');
  const tools = toolsSection();
  const toolOptions = tools.options;

  const tokenState = S.doctor && S.doctor.session_token
    ? h('span', {}, badge('session token set', 'ok'), ' ', h('button', { class: 'btn small', type: 'button', onclick: async () => { await api('POST', '/token', { token: null }); toast('Session token cleared', 'ok'); await loadDoctor(); route(); } }, 'Clear'))
    : (S.doctor && S.doctor.env_token ? badge('using GITHUB_TOKEN from the server environment', 'ok') : badge('no token: public repos only, 60 API requests/hour', 'warn'));

  const form = h('form', { novalidate: true, onsubmit: async (e) => {
    e.preventDefault();
    err.textContent = '';
    start.disabled = true;
    try {
      const body = {
        target: target.value, authorized: authBox.checked, authorized_by: authBy.value,
        token: token.value || null, remember_token: remember.checked,
        options: {
          recover: oRecover.cb.checked, no_fsck: !oFsck.cb.checked, no_entropy: !oEnt.cb.checked, check_domains: oDom.cb.checked, ...toolOptions(),
          use_gh_auth: oGh.cb.checked, fail_on: failOn.value, min_severity: minSev.value,
          max_commits: maxC.value ? Number(maxC.value) : null, github_repo: ghRepo.value,
          lost_shas: shas.value.split('\n').map((s) => s.trim()).filter(Boolean),
          skip_paths: skips.value.split('\n').map((s) => s.trim()).filter(Boolean),
          save_clone: saveClone.value.trim(),
        },
      };
      const r = await api('POST', '/jobs', body);
      token.value = '';
      location.hash = '#/job/' + r.id;
    } catch (ex) { err.textContent = ex.message; start.disabled = false; }
  } },
    h('div', { class: 'field' }, h('label', { for: 'f-target' }, 'Repository'), target,
      h('div', { class: 'hint' }, 'A GitHub URL or owner/name is mirror-cloned into a temp folder (deleted afterwards, unless you choose a folder under Advanced options). A local path is scanned in place, read-only, and also covers the reflog and dangling objects.')),
    h('div', { class: 'auth' },
      h('div', { class: 'check' }, authBox, h('label', { for: 'f-auth' }, h('strong', {}, 'I own this repository or have written permission to audit it.'))),
      h('div', { class: 'field' }, h('label', { for: 'f-authby' }, 'Authorized by / reason (recorded at the top of the report)'), authBy)),
    h('div', { class: 'field' }, h('label', { for: 'f-token' }, 'GitHub token'), token,
      h('div', { class: 'check' }, remember, h('label', { for: 'f-remember' }, 'Keep it for this UI session (memory only, never written to disk)')),
      h('div', { class: 'hint' }, tokenState, ' Needed for private repos and for GitHub’s force-push history. The token is never shown again, logged or stored.')),
    h('details', { class: 'adv' }, h('summary', {}, 'Advanced options'),
      oRecover.node, oFsck.node, oEnt.node, oDom.node, oGh.node,
      h('div', { class: 'cols2' },
        h('div', { class: 'field' }, h('label', { for: 'o-fail' }, 'Fail (exit 1) at or above'), failOn),
        h('div', { class: 'field' }, h('label', { for: 'o-min' }, 'Hide findings below'), minSev),
        h('div', { class: 'field' }, h('label', { for: 'o-max' }, 'Limit to newest N commits'), maxC, h('div', { class: 'hint' }, 'Not recommended: older history is then unchecked.')),
        h('div', { class: 'field' }, h('label', { for: 'o-ghrepo' }, 'GitHub repo for API lookups'), ghRepo)),
      h('div', { class: 'field' }, h('label', { for: 'o-shas' }, 'Extra deleted-commit SHAs to recover'), shas),
      h('div', { class: 'field' }, h('label', { for: 'o-skips' }, 'Skip paths (reported as a gap)'), skips),
      h('div', { class: 'field' }, h('label', { for: 'o-save' }, 'Save the clone to (folder on this machine)'), saveClone,
        h('div', { class: 'hint' }, 'Keeps the mirror clone as <folder>/<repo>.git, with the deleted commits the scan fetched from GitHub; an existing clone is never overwritten. It holds the secrets in plain text: keep it private.'))),
    tools.node,
    err, h('div', { class: 'row' }, start));

  v.appendChild(h('div', { class: 'grid2' },
    h('div', { class: 'card' }, form),
    h('div', {},
      h('div', { class: 'card' }, h('h3', {}, 'What you will get'),
        h('p', { class: 'small' }, 'Findings with type, location, status, redacted evidence, confidence and remediation, plus recoverable history, filtered false positives, a top-three action list and what could not be verified.')),
      h('div', { class: 'card' }, h('h3', {}, 'No target handy?'),
        h('p', { class: 'small' }, 'Use "Run demo scan" in the sidebar to watch a full scan of a synthetic repo, or "Run self-test" to run the test suite from here.')),
      h('div', { class: 'card' }, h('h3', {}, 'Safe by design'),
        h('p', { class: 'small' }, 'Discovered credentials are never tested against live systems and never shown in full. Your local repo is never modified.')))));
}

async function startSpecial(path, label) {
  try { const r = await api('POST', path, {}); location.hash = '#/job/' + r.id; }
  catch (e) { toast(label + ': ' + e.message, 'bad'); }
}

// ---------------------------------------------------------------- history
function summaryChips(sum) {
  if (!sum) return '';
  const bs = sum.by_severity || {};
  const kids = SEV.filter((s) => bs[s]).map((s) => badge(bs[s] + ' ' + s, s));
  return kids.length ? h('span', { class: 'chips' }, kids) : badge('clean', 'ok');
}
async function renderJobs(v) {
  v.appendChild(h('h2', {}, 'History'));
  const holder = h('div', {});
  const storageBox = h('div', {});
  v.appendChild(storageBox);
  v.appendChild(holder);
  const confirmArm = new Map();
  const loadStorage = async () => {
    let s;
    try { s = await api('GET', '/storage'); } catch (e) { return; }
    const run = (what, msg) => async () => {
      const r = await api('POST', '/cleanup', { what });
      toast(msg + ': freed ' + fmtBytes(r.freed_total), 'ok');
      await loadStorage(); if (what.includes('finished_jobs')) load();
    };
    const line = (label, value, btn, note) => h('div', { class: 'row space storage-row' }, h('div', {}, h('strong', {}, label), ' ', h('span', { class: 'muted' }, value), note ? h('div', { class: 'small muted' }, note) : null), btn);
    const wasOpen = !!(storageBox.firstChild && storageBox.firstChild.open);
    clear(storageBox).appendChild(h('details', { class: 'card' }, h('summary', {}, h('strong', {}, 'Storage and cleanup'), h('span', { class: 'muted small' }, '  ' + fmtBytes(s.jobs_bytes + s.stray.bytes + s.tool_cache_bytes) + ' on disk')),
      h('p', { class: 'small muted' }, 'Scans delete their own temporary clone when they end. Use these to remove what is left: working files of finished jobs, clones left by scans that were killed, and caches. Your own repositories are never touched.'),
      line('Working files of finished jobs', fmtBytes(s.work_bytes), armedButton('Delete working files', 'Click again to delete', 'danger', run(['job_files'], 'Working files deleted')), 'For example the demo repository. Reports and logs are kept.'),
      line('Leftover temporary clones', s.stray.count + ' (' + fmtBytes(s.stray.bytes) + ')', armedButton('Delete temp clones', 'Click again to delete', 'danger', run(['stray_temp'], 'Temp clones deleted')),
        s.stray.count ? 'From scans that were interrupted or run with --keep-clone. They contain the scanned secrets.' : 'None found.'),
      line('Scanner cache', fmtBytes(s.tool_cache_bytes), armedButton('Clear scanner cache', 'Click again to clear', 'danger', run(['tool_cache'], 'Scanner cache cleared')), 'Rules and databases of external scanners; they are downloaded again when needed.'),
      line('All finished jobs', s.jobs_total + ' job(s), ' + fmtBytes(s.jobs_bytes), armedButton('Delete all finished jobs', 'Click again: reports are lost', 'danger', run(['finished_jobs'], 'Jobs deleted')), 'Deletes their reports, logs and working files.')));
    storageBox.firstChild.open = wasOpen;
  };
  loadStorage();
  const load = async () => {
    let data;
    try { data = await api('GET', '/jobs'); } catch (e) { clear(holder).appendChild(h('p', { class: 'err' }, e.message)); return; }
    clear(holder);
    if (!data.jobs.length) { holder.appendChild(h('div', { class: 'card' }, h('p', {}, 'No jobs yet. Start a scan, or try the demo from the sidebar.'))); return; }
    const rows = data.jobs.map((j) => {
      const active = j.status === 'running' || j.status === 'queued';
      const del = h('button', { class: 'btn small danger', type: 'button', disabled: active, onclick: async (ev) => {
        const b = ev.currentTarget;
        if (!confirmArm.get(j.id)) { confirmArm.set(j.id, true); b.textContent = 'Click again to delete'; setTimeout(() => { confirmArm.delete(j.id); b.textContent = 'Delete'; }, 3000); return; }
        try { await api('DELETE', '/jobs/' + j.id); load(); } catch (e) { toast(e.message, 'bad'); }
      } }, 'Delete');
      return h('tr', {},
        h('td', { class: 'nowrap' }, fmtTime(j.created)),
        h('td', {}, badge(j.kind, 'muted')),
        h('td', { class: 'mono' }, j.target || '(self-test)'),
        h('td', {}, badge(j.status, j.status)),
        h('td', {}, summaryChips(j.summary)),
        h('td', { class: 'nowrap' }, fmtDur(j.started, j.ended)),
        h('td', { class: 'nowrap' }, h('a', { class: 'btn small', href: '#/job/' + j.id }, 'Open'), ' ', del));
    });
    holder.appendChild(h('div', { class: 'card tablewrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Started', 'Kind', 'Target', 'Status', 'Findings', 'Duration', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, rows))));
    if (data.jobs.some((j) => j.status === 'running' || j.status === 'queued') && !S.timers.length) S.timers.push(setInterval(load, 2500));
  };
  await load();
}

// ---------------------------------------------------------------- one job
function renderJob(v, id) {
  const head = h('div', { class: 'row space' });
  const logBox = h('pre', { class: 'log', id: 'logbox', 'aria-label': 'Scan log', tabindex: '0' });
  const bar = h('div', { class: 'progress indet', role: 'progressbar', 'aria-label': 'Scan running' }, h('span'));
  const stage = h('p', { class: 'muted small' });
  const results = h('div', {});
  const banner = h('div');
  v.appendChild(head); v.appendChild(banner);
  const logCard = h('div', { class: 'card' }, h('div', { class: 'row space' }, h('h3', {}, 'Live log'), h('span', { class: 'muted small' }, 'auto-scrolls while running')), bar, stage, logBox);
  v.appendChild(logCard); v.appendChild(results);
  let offset = 0, finished = false, resultShown = false, cleanShown = false;
  const cleanHolder = h('div', {});
  v.appendChild(cleanHolder);

  const paint = async () => {
    let data;
    try { data = await api('GET', '/jobs/' + id + '?offset=' + offset); }
    catch (e) { banner.textContent = ''; clear(banner).appendChild(h('p', { class: 'err' }, e.message)); stopTimers(); return; }
    const j = data.job;
    window.__lastJob = j;
    if (data.log) {
      logBox.appendChild(document.createTextNode(data.log));
      logBox.scrollTop = logBox.scrollHeight;
      const m = data.log.split('\n').reverse().find((l) => /^\[\d\/\d\]|^Cloning|^\[ui\]|^\[dns\]/.test(l));
      if (m) stage.textContent = 'Stage: ' + m;
    }
    offset = data.offset;
    clear(head);
    const active = j.status === 'running' || j.status === 'queued';
    head.appendChild(h('div', {}, h('h2', {}, j.kind === 'selftest' ? 'Self-test' : (j.kind === 'demo' ? 'Demo scan' : 'Scan')),
      h('p', { class: 'mono muted' }, j.target || ''), h('p', { class: 'small muted' }, 'Started ' + fmtTime(j.started || j.created) + ' · ' + fmtDur(j.started || j.created, j.ended))));
    const acts = h('div', { class: 'row' }, badge(j.status, j.status));
    if (active) acts.appendChild(h('button', { class: 'btn danger', type: 'button', onclick: async () => { try { await api('POST', '/jobs/' + id + '/cancel', {}); } catch (e) { toast(e.message, 'bad'); } } }, 'Cancel'));
    head.appendChild(acts);
    bar.hidden = !active;
    if (j.kind === 'selftest' && !active) {
      const ok = j.status === 'done';
      clear(banner).appendChild(h('div', { class: 'banner ' + (ok ? 'ok' : 'bad') }, ok ? 'Self-test passed: the scanner behaves as specified on this machine.' : 'Self-test failed. See the log below for the failing test.'));
    } else if (j.status === 'failed') {
      clear(banner).appendChild(h('div', { class: 'banner bad' }, 'The scan could not complete (exit code ' + j.exit_code + '). Read the log below: common causes are a wrong target, a missing token for a private repo, or no network.'));
    } else if (j.status === 'cancelled' || j.status === 'interrupted') {
      clear(banner).appendChild(h('div', { class: 'banner warn' }, 'This job was ' + j.status + ' before it finished.'));
    }
    if (!active) { finished = true; stopTimers(); }
    if (finished && data.has_result && !resultShown && j.kind !== 'selftest') {
      resultShown = true;
      try { const res = await api('GET', '/jobs/' + id + '/result'); renderResult(results, j, res); }
      catch (e) { results.appendChild(h('p', { class: 'err' }, 'Could not load result: ' + e.message)); }
    }
    if (finished && !cleanShown) { cleanShown = true; cleanupCard(cleanHolder, id); }
  };
  paint();
  S.timers.push(setInterval(() => { if (!finished) paint(); }, 1000));
}

/** After a job: remove its working files, or the whole job, without leaving the page. */
async function cleanupCard(holder, id) {
  let s = null;
  try { s = (await api('GET', '/storage')).jobs[id]; } catch (e) { return; }
  if (!s) return;
  const note = h('span', { class: 'muted small' });
  const filesBtn = armedButton('Delete working files', 'Click again to delete', 'danger', async () => {
    const r = await api('POST', '/cleanup', { what: ['job_files'], job_id: id });
    toast('Working files deleted: freed ' + fmtBytes(r.freed_total), 'ok');
    filesBtn.dataset.done = '1'; note.textContent = 'Nothing left to clean. The reports are kept.';
  });
  const jobBtn = armedButton('Delete this job', 'Click again: report is lost', 'danger', async () => {
    await api('DELETE', '/jobs/' + id); toast('Job deleted', 'ok'); location.hash = '#/jobs';
  });
  if (!s.work_bytes) { filesBtn.disabled = true; }
  clear(holder).appendChild(h('div', { class: 'card' }, h('h3', {}, 'Clean up'),
    h('p', { class: 'small muted' }, 'The scan already deleted its temporary clone. ' + (s.work_bytes ? 'Left over: ' + fmtBytes(s.work_bytes) + ' of working files (for example the demo repository).' : 'No working files are left.') + ' Your own repository is never touched.'),
    h('div', { class: 'row' }, filesBtn, jobBtn, note)));
}

// ---------------------------------------------------------------- results
function newest(f) {
  let best = f.occurrences[0], bt = -1;
  for (const o of f.occurrences) { const t = Date.parse(o.date) || 0; if (t > bt) { bt = t; best = o; } }
  return { occ: best, ts: bt };
}
function statusClass(s) { return s === 'current tree' ? 'bad' : (s === 'history only' ? 'warn' : 'muted'); }

function renderResult(root, job, data) {
  clear(root);
  const dc = (data.deleted_commits || []).length;
  const dom = data.domains || [];
  const deadN = dom.filter((r) => DEAD.has(r.verdict)).length;
  const tabsDef = [['overview', 'Overview'], ['findings', 'Findings (' + data.findings.length + ')'],
    ['deleted', 'Deleted commits (' + dc + ')'], ['domains', 'Domains (' + dom.length + (deadN ? ', ' + deadN + ' dead' : '') + ')'],
    ['tools', 'Other scanners (' + (data.tool_findings || []).length + ')'], ['history', 'Deleted files'], ['filtered', 'Filtered'], ['gaps', 'Not verified'], ['raw', 'Report & downloads']];
  const tabs = h('div', { class: 'tabs', role: 'tablist' });
  const pane = h('div');
  const filter = { sev: new Set(SEV), status: '', conf: '', cat: '', q: '', sort: 'severity',
    dq: '', dsrc: '', dfind: false, mq: '', mverd: null, mstatus: '', tq: '', ttool: '', tnew: false, tsev: new Set(SEV) };
  const show = (key) => {
    tabs.querySelectorAll('.tab').forEach((t) => t.setAttribute('aria-selected', String(t.dataset.k === key)));
    clear(pane);
    ({ overview: tabOverview, findings: tabFindings, deleted: tabDeleted, domains: tabDomains, tools: tabTools, history: tabHistory, filtered: tabFiltered, gaps: tabGaps, raw: tabRaw }[key])(pane, job, data, filter, show);
  };
  tabsDef.forEach(([k, label]) => tabs.appendChild(h('button', { class: 'tab', type: 'button', role: 'tab', 'data-k': k, 'aria-selected': 'false', onclick: () => show(k) }, label)));
  root.appendChild(tabs); root.appendChild(pane);
  show('overview');
}

function tabOverview(p, job, data, filter, show) {
  const sum = data.summary || { total: data.findings.length, by_severity: {}, by_status: {} };
  const gate = job.exit_code === 1;
  p.appendChild(h('div', { class: 'banner ' + (sum.total === 0 ? 'ok' : (gate ? 'bad' : 'warn')) },
    sum.total === 0 ? 'No findings above the filtering thresholds. Check "Not verified" for what this scan could not cover.'
      : (gate ? 'Gate failed: at least one finding reached the fail-on severity (exit code 1).' : sum.total + ' finding(s). The fail-on gate was not triggered.')));
  const bs = sum.by_severity || {};
  const stats = h('div', { class: 'stats' }, h('div', { class: 'stat' }, h('div', { class: 'n' }, String(sum.total)), h('div', { class: 'l' }, 'total')));
  SEV.forEach((s) => stats.appendChild(h('button', { class: 'stat ' + s, type: 'button', title: 'Show ' + s + ' findings', onclick: () => { filter.sev = new Set([s]); show('findings'); } }, h('div', { class: 'n' }, String(bs[s] || 0)), h('div', { class: 'l' }, s))));
  p.appendChild(stats);
  const tot = Math.max(1, SEV.reduce((a, s) => a + (bs[s] || 0), 0));
  const barEl = h('div', { class: 'bar', 'aria-hidden': 'true' });
  SEV.forEach((s) => { if (bs[s]) { const sp = h('span', { class: s }); sp.style.width = (100 * bs[s] / tot) + '%'; barEl.appendChild(sp); } });
  p.appendChild(barEl);
  const st = sum.by_status || {};
  if (Object.keys(st).length) p.appendChild(h('p', {}, h('span', { class: 'muted' }, 'By status: '), Object.entries(st).map(([k, n]) => [badge(n + ' ' + k, statusClass(k)), ' '])));

  const dcN = (data.deleted_commits || []).length, dm = sum.domains || { total: 0, dead: 0 };
  p.appendChild(h('div', { class: 'card' }, h('h3', {}, 'Also found'),
    h('div', { class: 'row' },
      h('button', { class: 'btn', type: 'button', onclick: () => show('deleted') }, dcN + ' deleted commit(s) \u2192'),
      h('button', { class: 'btn', type: 'button', onclick: () => { filter.mverd = null; show('domains'); } },
        dm.total + ' domain(s)' + (dm.dead ? ', ' + dm.dead + ' dead' : '') + (dm.takeover_candidates ? ', ' + dm.takeover_candidates + ' takeover candidate(s)' : '') + ' \u2192'),
      (data.tools || []).length ? h('button', { class: 'btn', type: 'button', onclick: () => show('tools') },
        (data.tool_findings || []).length + ' from other scanners' + ((sum.tool_findings || {}).only_found_by_tool ? ', ' + sum.tool_findings.only_found_by_tool + ' secret(s) only they found' : '') + ' \u2192') : null)));
  (data.saved_clones || []).forEach((c) => p.appendChild(h('div', { class: 'banner warn' },
    h('strong', {}, 'Clone saved: '), h('code', {}, c.path),
    c.role === 'scanned' ? ' (the clone that was scanned' : ' (GitHub mirror used to recover deleted commits',
    c.lost_commits ? ', with the recovered commits under refs/batman-lost/). ' : '). ',
    'It holds the leaked secrets in plain text: keep it private and delete it when you are done.')));
  p.appendChild(h('div', { class: 'card' }, h('h3', {}, 'Top three actions'), h('ol', {}, (data.top_actions || []).map((a) => h('li', {}, inline(a))))));
  const inv = data.inventory || {}, stt = data.stats || {};
  const kv = [
    ['HEAD', inv.head], ['Refs', `${inv.refs_total || 0} (${inv.branches || 0} branches, ${inv.tags || 0} tags, ${inv.pull_refs || 0} PR refs, ${inv.stash || 0} stash)`],
    ['Reachable commits', inv.reachable_commits], ['Commits diff-scanned', stt.commits_scanned], ['Files scanned', stt.files_scanned],
    ['Reflog entries', inv.reflog_entries], ['Unreachable commits', inv.unreachable_commits === undefined ? 'n/a (remote clone)' : inv.unreachable_commits],
    ['Unreachable blobs', inv.unreachable_blobs === undefined ? 'n/a' : `${inv.unreachable_blobs} (${stt.blobs_scanned || 0} scanned)`],
    ['False positives filtered', stt.filtered || 0], ['GitHub history recovery', (inv.recovery || ['not run']).join('; ')],
  ];
  p.appendChild(h('div', { class: 'card' }, h('h3', {}, 'Scope covered'), h('dl', { class: 'kv' }, kv.map(([k, val]) => [h('dt', {}, k), h('dd', {}, String(val == null ? '' : val))]))));
  p.appendChild(h('div', { class: 'card' }, h('h3', {}, 'Authorization & safety'),
    h('p', {}, h('strong', {}, 'Authorization: '), data.authorization), h('p', { class: 'small muted' }, 'Discovered credentials were not tested against any live system. Evidence is redacted everywhere.')));
}

let REPRO_SETUP = [];   // "get the repository" commands for the job on screen; prepended to every copied set of steps

function tabFindings(p, job, data, filter) {
  REPRO_SETUP = (data.reproduce && data.reproduce.setup) || [];
  const list = h('div');
  const count = h('span', { class: 'muted small' });
  const q = h('input', { type: 'text', placeholder: 'Search type, path, evidence, commit...', 'aria-label': 'Search findings', value: filter.q });
  const sel = (label, key, opts) => h('label', { class: 'small' }, label + ' ', h('select', { 'aria-label': label, onchange: (e) => { filter[key] = e.target.value; draw(); } },
    opts.map(([v, t]) => h('option', { value: v, selected: filter[key] === v }, t))));
  const cats = [...new Set(data.findings.map((f) => f.category))];
  const chipEls = SEV.map((s) => h('button', { class: 'badge chip ' + s, type: 'button', 'aria-pressed': String(filter.sev.has(s)), onclick: (e) => {
    filter.sev.has(s) ? filter.sev.delete(s) : filter.sev.add(s); e.currentTarget.setAttribute('aria-pressed', String(filter.sev.has(s))); draw(); } }, s));
  const bar = h('div', { class: 'card' },
    h('div', { class: 'row' }, h('div', { class: 'chips' }, chipEls), q),
    h('div', { class: 'row' },
      sel('Status', 'status', [['', 'all'], ['current tree', 'current tree'], ['history only', 'history only'], ['unreachable/deleted commit only', 'unreachable / deleted']]),
      sel('Confidence', 'conf', [['', 'all'], ['high', 'high'], ['medium', 'medium'], ['low', 'low']]),
      sel('Category', 'cat', [['', 'all'], ...cats.map((c) => [c, c])]),
      sel('Sort', 'sort', [['severity', 'severity, then recency'], ['recency', 'newest first'], ['confidence', 'confidence']]),
      h('button', { class: 'btn small', type: 'button', onclick: () => list.querySelectorAll('details').forEach((d) => { d.open = true; }) }, 'Expand all'),
      h('button', { class: 'btn small', type: 'button', onclick: () => list.querySelectorAll('details').forEach((d) => { d.open = false; }) }, 'Collapse all'),
      count));
  q.addEventListener('input', () => { filter.q = q.value; draw(); });
  p.appendChild(bar); p.appendChild(list);

  const draw = () => {
    const needle = filter.q.trim().toLowerCase();
    let items = data.findings.map((f) => ({ f, n: newest(f) })).filter(({ f, n }) =>
      filter.sev.has(f.severity) && (!filter.status || f.status === filter.status) && (!filter.conf || f.confidence === filter.conf) && (!filter.cat || f.category === filter.cat)
      && (!needle || [f.type, f.rule, f.evidence, f.status, f.fingerprint, n.occ.path, n.occ.commit, n.occ.author].join(' ').toLowerCase().includes(needle)));
    items.sort((a, b) => filter.sort === 'recency' ? b.n.ts - a.n.ts
      : filter.sort === 'confidence' ? (CONF_RANK[a.f.confidence] - CONF_RANK[b.f.confidence]) || (SEV_RANK[a.f.severity] - SEV_RANK[b.f.severity])
        : (SEV_RANK[a.f.severity] - SEV_RANK[b.f.severity]) || (b.n.ts - a.n.ts));
    count.textContent = items.length + ' of ' + data.findings.length + ' shown';
    clear(list);
    if (!items.length) list.appendChild(h('div', { class: 'card' }, h('p', { class: 'muted' }, 'No findings match these filters.')));
    items.forEach(({ f, n }, i) => list.appendChild(findingCard(f, n, i + 1)));
  };
  draw();
}

// Manual verification steps from findings.json. Commands are shown as text and copied, never run by the UI.
function reproSteps(f) {
  const steps = f.reproduce || [];
  if (!steps.length) return null;
  const script = () => ['# ' + f.type + ' (' + f.fingerprint + ')', '# The "show" step prints the secret in full. Never use the credential to test it.']
    .concat(REPRO_SETUP.map((s) => s.cmd), steps.filter((s) => s.cmd).map((s) => '# ' + s.title + '\n' + s.cmd)).join('\n\n') + '\n';
  return h('details', { class: 'repro' }, h('summary', {}, 'Steps to reproduce'),
    h('p', { class: 'small muted' }, 'Run these in a mirror clone of the repository (the first command in reproduce.md). They only read. The "show" step prints the secret in full: not on a shared screen, and never use it to log in or call an API.'),
    h('ol', {}, steps.map((s) => h('li', {},
      h('div', {}, s.title),
      s.cmd ? h('code', { class: 'block' }, s.cmd) : null,
      s.url && s.url.startsWith('https://github.com/') ? h('div', {}, h('a', { href: s.url, target: '_blank', rel: 'noopener noreferrer' }, s.url)) : null,
      s.expect ? h('div', { class: 'small muted' }, 'Expected: ' + s.expect) : null))),
    h('div', { class: 'row' }, h('button', { class: 'btn small', type: 'button', onclick: () => copyText(script(), 'Commands') }, 'Copy commands')));
}

function findingCard(f, n, idx) {
  const o = n.occ;
  const loc = o.path + (o.line ? ':' + o.line : '');
  const refs = f.refs && f.refs.length ? f.refs.join(', ') : (o.source === 'reachable' ? 'n/a' : 'none (unreachable)');
  const snippet = JSON.stringify({ ignore: [{ fingerprint: f.fingerprint, rule: f.rule, reason: 'FILL IN: why this is safe to ignore' }] }, null, 2);
  const occRows = f.occurrences.slice(0, 25).map((x) => h('tr', {}, h('td', { class: 'mono' }, x.path + (x.line ? ':' + x.line : '')), h('td', { class: 'mono' }, short(x.commit)), h('td', {}, x.source + (x.op ? ' / ' + x.op : '')), h('td', {}, x.author), h('td', { class: 'nowrap' }, x.date)));
  return h('details', { class: 'finding ' + f.severity },
    h('summary', {}, badge(f.severity, f.severity), h('span', { class: 'ttl' }, '#' + idx + ' ' + f.type), badge(f.status, statusClass(f.status)), badge(f.confidence + ' confidence', 'muted'), (f.also_found_by || []).length ? badge('also: ' + f.also_found_by.join(', '), 'ok') : null, h('span', { class: 'loc mono', title: loc }, loc)),
    h('div', { class: 'body' },
      h('dl', { class: 'kv' },
        h('dt', {}, 'Type'), h('dd', {}, f.type + ' (' + f.rule + ', ' + f.category + ')'),
        h('dt', {}, 'Location'), h('dd', {}, h('span', { class: 'mono' }, loc), ' · commit ', h('code', { class: 'in' }, short(o.commit)), ' · branch/tag: ' + refs + ' · author: ' + (o.author || 'n/a') + ' · date: ' + (o.date || 'n/a')),
        h('dt', {}, 'Status'), h('dd', {}, h('strong', {}, f.status), ': ' + f.status_detail),
        h('dt', {}, 'Evidence'), h('dd', {}, h('code', { class: 'block' }, f.evidence)),
        h('dt', {}, 'Confidence'), h('dd', {}, h('strong', {}, f.confidence), ': ' + f.confidence_reason),
        h('dt', {}, 'Remediation'), h('dd', {}, f.remediation),
        (f.also_found_by || []).length ? [h('dt', {}, 'Also found by'), h('dd', {}, f.also_found_by.join(', ') + ' (independent detection at the same place)')] : null,
        h('dt', {}, 'Fingerprint'), h('dd', {}, h('code', { class: 'in' }, f.fingerprint), f.suppressed ? [' ', badge('suppressed: ' + f.suppressed, 'warn')] : null)),
      f.occurrence_count > 1 ? h('details', {}, h('summary', {}, f.occurrence_count + ' occurrences'), h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Where', 'Commit', 'Source', 'Author', 'Date'].map((x) => h('th', {}, x)))), h('tbody', {}, occRows)))) : null,
      reproSteps(f),
      h('div', { class: 'row' },
        h('button', { class: 'btn small', type: 'button', onclick: () => copyText(snippet, 'Ignore snippet') }, 'Copy ignore snippet'),
        h('button', { class: 'btn small', type: 'button', onclick: () => copyText(`${f.severity.toUpperCase()} ${f.type} ${loc} @ ${short(o.commit)} [${f.status}] ${f.evidence}`, 'Summary') }, 'Copy summary'),
        h('span', { class: 'muted small' }, 'Ignore snippets belong in a config file OUTSIDE the scanned repo (see the Manual).'))));
}

function tabHistory(p, job, data) {
  const gone = data.findings.filter((f) => f.rule.startsWith('file-') && f.status === 'history only');
  p.appendChild(h('div', { class: 'card' }, h('h3', {}, 'Sensitive files removed from HEAD but still in history'),
    h('p', { class: 'small muted' }, 'Deleting a file does not remove it from history: anyone with a clone can restore it. Deleted and force-pushed commits have their own tab.'),
    gone.length ? h('table', {}, h('thead', {}, h('tr', {}, ['File', 'Deleted in', 'By', 'Date'].map((x) => h('th', {}, x)))),
      h('tbody', {}, gone.map((f) => { const d = f.occurrences.find((o) => o.op === 'deleted') || f.occurrences[0]; return h('tr', {}, h('td', { class: 'mono' }, d.path), h('td', { class: 'mono' }, short(d.commit)), h('td', {}, d.author), h('td', { class: 'nowrap' }, d.date)); })))
      : h('p', { class: 'muted' }, 'None found.')));
}

function tabDeleted(p, job, data, filter, show) {
  const all = data.deleted_commits || [];
  p.appendChild(h('div', { class: 'card' }, h('h3', {}, 'Deleted commits'),
    h('p', { class: 'small muted' }, 'Commits that no branch or tag reaches any more: reflog-only (e.g. after amend, reset or rebase), dangling (reflog expired but not yet garbage-collected), and, for GitHub repos, commits lost to a force-push or a deleted branch. They can still hold secrets and can usually be restored with the command shown on each card.')));
  if (!all.length) {
    p.appendChild(h('div', { class: 'card' }, h('p', { class: 'muted' }, data.recovery_ran ? 'No deleted commits were found.' : 'No deleted commits were found in what was checked. GitHub force-push recovery was not run in this scan (no GitHub remote, recovery disabled or no network).')));
    return;
  }
  const list = h('div'), count = h('span', { class: 'muted small' });
  const q = h('input', { type: 'text', placeholder: 'Search hash, message, author, file...', 'aria-label': 'Search deleted commits', value: filter.dq });
  const srcs = [...new Set(all.flatMap((c) => c.sources))];
  const srcSel = h('select', { 'aria-label': 'Source', onchange: (e) => { filter.dsrc = e.target.value; draw(); } },
    [h('option', { value: '' }, 'all sources'), ...srcs.map((x) => h('option', { value: x, selected: filter.dsrc === x }, SRC_LABEL[x] || x))]);
  const onlyF = h('input', { type: 'checkbox', id: 'd-onlyf', checked: filter.dfind, onchange: (e) => { filter.dfind = e.target.checked; draw(); } });
  let shown = all;
  p.appendChild(h('div', { class: 'card' },
    h('div', { class: 'row' }, q, srcSel, h('span', { class: 'check' }, onlyF, h('label', { for: 'd-onlyf' }, 'only with findings'))),
    h('div', { class: 'row' },
      h('button', { class: 'btn small', type: 'button', onclick: () => copyText(shown.map((c) => c.sha).join('\n'), shown.length + ' hash(es)') }, 'Copy hashes'),
      h('button', { class: 'btn small', type: 'button', onclick: () => downloadCsv('deleted-commits.csv', ['hash', 'date', 'author', 'email', 'source', 'subject', 'files_changed', 'findings', 'restore'],
        shown.map((c) => [c.sha, c.date, c.author, c.author_email, c.sources.join('+'), c.subject, c.files_total, c.findings.length, c.restore])) }, 'Download CSV'),
      h('button', { class: 'btn small', type: 'button', onclick: () => list.querySelectorAll('details').forEach((d) => { d.open = true; }) }, 'Expand all'),
      h('button', { class: 'btn small', type: 'button', onclick: () => list.querySelectorAll('details').forEach((d) => { d.open = false; }) }, 'Collapse all'),
      count)));
  q.addEventListener('input', () => { filter.dq = q.value; draw(); });
  p.appendChild(list);
  const draw = () => {
    const n = filter.dq.trim().toLowerCase();
    shown = all.filter((c) => (!filter.dsrc || c.sources.includes(filter.dsrc)) && (!filter.dfind || c.findings.length)
      && (!n || [c.sha, c.subject, c.body, c.author, c.author_email, ...c.files.map((f) => f.path)].join(' ').toLowerCase().includes(n)));
    count.textContent = shown.length + ' of ' + all.length + ' shown';
    clear(list);
    if (!shown.length) list.appendChild(h('div', { class: 'card' }, h('p', { class: 'muted' }, 'No commits match these filters.')));
    shown.forEach((c) => list.appendChild(commitCard(c, data, filter, show)));
  };
  draw();
}

function commitCard(c, data, filter, show) {
  const worst = c.findings.length ? SEV.find((sv) => c.findings.some((f) => f.severity === sv)) : '';
  const unf = c.sources.includes('unfetchable');
  const row = (k, v) => [h('dt', {}, k), h('dd', {}, v)];
  const files = c.files.length ? h('div', { class: 'tablewrap' }, h('table', {}, h('tbody', {},
    c.files.map((f) => h('tr', {}, h('td', { class: 'mono nowrap' }, f.status === 'A' ? 'added' : f.status === 'D' ? 'deleted' : f.status === 'M' ? 'modified' : f.status), h('td', { class: 'mono' }, f.path)))),
    c.files_total > c.files.length ? h('caption', { class: 'muted small' }, '… and ' + (c.files_total - c.files.length) + ' more file(s)') : null)) : (unf ? '' : h('span', { class: 'muted' }, c.parents.length > 1 ? 'merge commit (no own file changes)' : 'no file changes'));
  const why = [c.sources.map((x) => SRC_LABEL[x] || x).join(', ')];
  if (c.ref) why.push('ref ' + c.ref);
  if (c.when) why.push(c.when);
  if (c.actor) why.push('by ' + c.actor);
  return h('details', { class: 'finding ' + (worst || 'low') },
    h('summary', {},
      c.sources.map((x) => badge(SRC_LABEL[x] || x, x === 'unfetchable' ? 'muted' : 'warn')),
      c.findings.length ? badge(c.findings.length + ' finding' + (c.findings.length > 1 ? 's' : ''), worst) : null,
      h('span', { class: 'mono' }, c.short), h('span', { class: 'ttl' }, c.subject || '(no message)'),
      h('span', { class: 'loc' }, (c.date || '').slice(0, 10) + (c.author ? ' · ' + c.author : ''))),
    h('div', { class: 'body' },
      unf ? h('p', { class: 'banner warn' }, 'Only the hash is known. GitHub reported this commit but it could not be fetched: it was probably garbage-collected, never pushed, or access was denied.') : null,
      h('dl', { class: 'kv' },
        row('Commit', [h('code', { class: 'in' }, c.sha), ' ', h('button', { class: 'btn small', type: 'button', onclick: () => copyText(c.sha, 'Hash') }, 'Copy')]),
        unf ? null : row('Message', h('div', { class: 'msg' }, c.subject + (c.body ? '\n\n' + c.body : ''))),
        unf ? null : row('Author', (c.author || 'n/a') + (c.author_email ? ' <' + c.author_email + '>' : '') + ' · ' + (c.date || 'n/a')),
        unf || !c.committer ? null : row('Committer', c.committer + ' · ' + (c.commit_date || '')),
        unf ? null : row('Parents', c.parents.length ? c.parents.map((x) => h('code', { class: 'in' }, x.slice(0, 12))) : 'none (root commit)'),
        row('Why it is gone', why.join(' · ')),
        c.reflog.length ? row('Reflog', h('div', { class: 'mono small' }, c.reflog.map((x) => h('div', {}, x)))) : null,
        unf ? null : row('Files changed (' + c.files_total + ')', files),
        row('Findings in it', c.findings.length ? c.findings.map((f) => [h('button', { class: 'badge chip ' + f.severity, type: 'button', title: 'Open in Findings',
          onclick: () => { filter.q = f.fingerprint; filter.sev = new Set(SEV); filter.status = ''; filter.conf = ''; filter.cat = ''; show('findings'); } }, f.severity + ': ' + f.type), ' ']) : h('span', { class: 'muted' }, 'none')),
        c.restore ? row('Restore', [h('code', { class: 'block' }, c.restore), h('button', { class: 'btn small', type: 'button', onclick: () => copyText(c.restore, 'Command') }, 'Copy command')]) : null)));
}

function tabDomains(p, job, data, filter) {
  const all = data.domains || [], meta = data.domains_meta || {};
  const cnt = {};
  all.forEach((r) => { cnt[r.verdict] = (cnt[r.verdict] || 0) + 1; });
  p.appendChild(h('div', { class: 'card' }, h('h3', {}, 'Domains and subdomains referenced in the code'),
    h('p', { class: 'small muted' }, 'Collected from every added line in all history (including deleted and unreachable commits), skipping lock files, vendored code and well-known public sites. A dead name that code still points at can break features, and a dangling CNAME or an expired domain can be taken over by someone else.')));
  if (!all.length) { p.appendChild(h('div', { class: 'card' }, h('p', { class: 'muted' }, 'No domains or subdomains were found.'))); return; }
  if (!meta.checked) p.appendChild(h('div', { class: 'banner warn' }, 'DNS was not checked in this scan, so nothing can be called dead yet. Start a new scan with "Check domains found in the code with DNS" ticked (CLI: --resolve-domains).'));
  else if (meta.resolver === 'unavailable') p.appendChild(h('div', { class: 'banner bad' }, 'DNS did not answer from this machine (offline, blocked or no resolver), so no domain was judged. Re-run from a machine with working DNS.'));
  else if (meta.resolver === 'system') p.appendChild(h('div', { class: 'banner warn' }, 'Checked with the system resolver only (dig is not installed): "dead" may also mean "no address records", and dangling CNAMEs cannot be detected. Install dig for precise results.'));
  else if (meta.resolver === 'fixture') p.appendChild(h('div', { class: 'banner warn' }, 'Simulated DNS answers (demo data). Nothing was looked up.'));
  if (meta.over_limit) p.appendChild(h('div', { class: 'banner warn' }, meta.over_limit + ' public domain(s) beyond the resolve limit are listed as "not checked".'));
  if (filter.mverd === null) filter.mverd = new Set(Object.keys(cnt).some((k) => DEAD.has(k)) ? [...DEAD] : Object.keys(VERDICT));
  const stats = h('div', { class: 'stats' });
  const order = ['takeover-candidate', 'dead-domain', 'dead-subdomain', 'no-address', 'unknown', 'unchecked', 'alive', 'internal'];
  const tbody = h('tbody'), count = h('span', { class: 'muted small' });
  const q = h('input', { type: 'text', placeholder: 'Search domain, path, commit...', 'aria-label': 'Search domains', value: filter.mq });
  let shown = all;
  const paintStats = () => {
    clear(stats);
    stats.appendChild(h('button', { class: 'stat', type: 'button', onclick: () => { filter.mverd = new Set(Object.keys(VERDICT)); draw(); }, title: 'Show all' }, h('div', { class: 'n' }, String(all.length)), h('div', { class: 'l' }, 'all')));
    order.filter((k) => cnt[k]).forEach((k) => {
      const on = filter.mverd.has(k);
      stats.appendChild(h('button', { class: 'stat ' + (VERDICT[k][1] === 'ok' || VERDICT[k][1] === 'muted' || VERDICT[k][1] === 'warn' ? '' : VERDICT[k][1]), type: 'button', 'aria-pressed': String(on), title: 'Toggle ' + VERDICT[k][0],
        onclick: () => { on ? filter.mverd.delete(k) : filter.mverd.add(k); draw(); } },
        h('div', { class: 'n' }, String(cnt[k])), h('div', { class: 'l' }, VERDICT[k][0] + (on ? ' ✓' : ''))));
    });
  };
  const statusSel = h('select', { 'aria-label': 'Status', onchange: (e) => { filter.mstatus = e.target.value; draw(); } },
    [['', 'any status'], ['current tree', 'still in current code'], ['history only', 'history only'], ['unreachable/deleted commit only', 'deleted commits only']].map(([v, t]) => h('option', { value: v, selected: filter.mstatus === v }, t)));
  p.appendChild(stats);
  p.appendChild(h('div', { class: 'card' },
    h('div', { class: 'row' }, q, statusSel),
    h('div', { class: 'row' },
      h('button', { class: 'btn small', type: 'button', onclick: () => copyText(shown.map((r) => r.domain).join('\n'), shown.length + ' domain(s)') }, 'Copy shown domains'),
      h('button', { class: 'btn small', type: 'button', onclick: () => downloadCsv('domains.csv', ['domain', 'verdict', 'detail', 'cname', 'status', 'occurrences', 'first_seen_path', 'first_seen_commit', 'first_seen_date'],
        shown.map((r) => [r.domain, r.verdict, r.detail, r.cname || '', r.status, r.occurrences, (r.first_seen || {}).path || '', (r.first_seen || {}).commit || '', (r.first_seen || {}).date || ''])) }, 'Download CSV'),
      count)));
  q.addEventListener('input', () => { filter.mq = q.value; draw(); });
  p.appendChild(h('div', { class: 'card tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Domain', 'Verdict', 'What DNS says', 'Seen', 'First seen in'].map((x) => h('th', {}, x)))), tbody)));
  const draw = () => {
    paintStats();
    const n = filter.mq.trim().toLowerCase();
    shown = all.filter((r) => filter.mverd.has(r.verdict) && (!filter.mstatus || r.status === filter.mstatus)
      && (!n || [r.domain, ...r.paths, ...r.sample.map((o) => o.commit)].join(' ').toLowerCase().includes(n)));
    count.textContent = shown.length + ' of ' + all.length + ' shown';
    clear(tbody);
    if (!shown.length) tbody.appendChild(h('tr', {}, h('td', { colspan: '5', class: 'muted' }, 'Nothing matches these filters.')));
    shown.forEach((r) => {
      const fs = r.first_seen || {}, [vl, vc] = VERDICT[r.verdict] || [r.verdict, 'muted'];
      tbody.appendChild(h('tr', {},
        h('td', {}, h('div', { class: 'mono' }, r.domain), h('div', { class: 'small muted' }, r.kind + (r.provider ? ' · ' + r.provider : ''))),
        h('td', {}, badge(vl, vc), ' ', h('div', { class: 'small muted' }, r.dns_confidence ? r.dns_confidence + ' confidence' : '')),
        h('td', { class: 'small' }, r.detail, r.cname ? h('div', { class: 'mono muted' }, 'CNAME ' + r.cname) : null),
        h('td', {}, badge(r.status, statusClass(r.status)), h('div', { class: 'small muted' }, r.occurrences + (r.occurrences === 1 ? ' time' : ' times') + (r.in_code ? '' : ' (docs/tests only)'))),
        h('td', { class: 'small' }, h('details', {}, h('summary', { class: 'mono' }, (fs.path || '') + (fs.line ? ':' + fs.line : '')),
          h('div', { class: 'small' }, 'commit ', h('code', { class: 'in' }, short(fs.commit)), ' · ' + (fs.date || '').slice(0, 10) + ' · ' + (fs.author || '')),
          r.sample.length > 1 ? h('ul', { class: 'small' }, r.sample.map((o) => h('li', { class: 'mono' }, o.path + ':' + o.line + ' @ ' + short(o.commit) + ' (' + o.source + ')'))) : null))));
    });
  };
  draw();
}

function tabTools(p, job, data, filter, show) {
  const rows = data.tools || [], all = data.tool_findings || [];
  p.appendChild(h('div', { class: 'card' }, h('h3', {}, 'Other security scanners'),
    h('p', { class: 'small muted' }, 'Findings from external tools run over the same repository. Secret scanners cover all history; SAST, dependency and misconfiguration scanners cover only the current tree (HEAD). Secret values are redacted. A secret that another scanner found but github-batman did not is worth a manual look.')));
  if (!rows.length) { p.appendChild(h('div', { class: 'card' }, h('p', { class: 'muted' }, 'No extra scanners were run. Start a new scan and tick some under "Extra scanners" (CLI: --tools).'))); return; }
  if (rows.some((r) => r.version === 'fixture')) p.appendChild(h('div', { class: 'banner warn' }, 'Simulated scanner output (demo data). No external tool was run.'));
  p.appendChild(h('div', { class: 'card tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Scanner', 'Status', 'Scope', 'Findings', 'Only this scanner', 'Time', 'Note'].map((x) => h('th', {}, x)))),
    h('tbody', {}, rows.map((r) => h('tr', {}, h('td', {}, h('strong', {}, r.label), r.version && r.version !== 'fixture' ? h('div', { class: 'small muted' }, 'v' + r.version) : null),
      h('td', {}, badge(r.status, TOOL_STATUS[r.status] || 'muted')), h('td', { class: 'small' }, r.scope === 'history' ? 'all history' : r.scope === 'tree' ? 'current tree' : r.scope),
      h('td', { class: 'num' }, String(r.count)), h('td', { class: 'num' }, r.kind === 'secrets' ? String(r.new) : '–'), h('td', { class: 'num nowrap' }, r.seconds + 's'), h('td', { class: 'small' }, r.note)))))));
  if (!all.length) { p.appendChild(h('div', { class: 'card' }, h('p', { class: 'muted' }, 'The scanners that ran reported nothing.'))); return; }
  const tbody = h('tbody'), count = h('span', { class: 'muted small' });
  const q = h('input', { type: 'text', placeholder: 'Search title, file, rule, CWE, commit...', 'aria-label': 'Search other scanners’ findings', value: filter.tq });
  const toolSel = h('select', { 'aria-label': 'Scanner', onchange: (e) => { filter.ttool = e.target.value; draw(); } },
    [['', 'all scanners'], ...[...new Set(all.map((t) => t.tool))].map((t) => [t, t])].map(([v, t]) => h('option', { value: v, selected: filter.ttool === v }, t)));
  const chips = SEV.map((s) => h('button', { class: 'badge chip ' + s, type: 'button', 'aria-pressed': String(filter.tsev.has(s)), onclick: (e) => {
    filter.tsev.has(s) ? filter.tsev.delete(s) : filter.tsev.add(s); e.currentTarget.setAttribute('aria-pressed', String(filter.tsev.has(s))); draw(); } }, s));
  const onlyBox = h('input', { type: 'checkbox', id: 'tnew', checked: filter.tnew, onchange: (e) => { filter.tnew = e.target.checked; draw(); } });
  let shown = all;
  p.appendChild(h('div', { class: 'card' },
    h('div', { class: 'row' }, h('div', { class: 'chips' }, chips), q, toolSel),
    h('div', { class: 'row' }, h('div', { class: 'check' }, onlyBox, h('label', { for: 'tnew' }, 'Only secrets that github-batman did not find')),
      h('button', { class: 'btn small', type: 'button', onclick: () => downloadCsv('other-scanners.csv', ['scanner', 'severity', 'category', 'rule', 'title', 'file', 'line', 'commit', 'cwe', 'also_found_by_batman', 'message'],
        shown.map((t) => [t.tool, t.severity, t.category, t.rule, t.title, t.file, t.line || '', t.commit, (t.cwe || []).join(' '), t.batman, t.message])) }, 'Download CSV'), count)));
  q.addEventListener('input', () => { filter.tq = q.value; draw(); });
  p.appendChild(h('div', { class: 'card tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Severity', 'Scanner', 'Finding', 'Where', 'github-batman'].map((x) => h('th', {}, x)))), tbody)));
  const draw = () => {
    const n = filter.tq.trim().toLowerCase();
    shown = all.filter((t) => filter.tsev.has(t.severity) && (!filter.ttool || t.tool === filter.ttool) && (!filter.tnew || (t.category === 'secret' && t.new))
      && (!n || [t.title, t.file, t.rule, t.commit, (t.cwe || []).join(' '), t.message].join(' ').toLowerCase().includes(n)));
    count.textContent = shown.length + ' of ' + all.length + ' shown';
    clear(tbody);
    if (!shown.length) tbody.appendChild(h('tr', {}, h('td', { colspan: '5', class: 'muted' }, 'Nothing matches these filters.')));
    shown.forEach((t) => {
      const where = t.file + (t.line ? ':' + t.line : '');
      tbody.appendChild(h('tr', {},
        h('td', {}, badge(t.severity, t.severity)), h('td', {}, t.tool, h('div', { class: 'small muted' }, t.category + (t.scope === 'tree' ? ' · HEAD only' : ''))),
        h('td', {}, h('div', {}, t.title), t.evidence ? h('div', { class: 'small' }, 'evidence ', h('code', { class: 'in' }, t.evidence)) : null,
          t.category !== 'secret' && t.message && t.message.split('\n')[0] !== t.title ? h('div', { class: 'small muted' }, t.message.split('\n')[0].slice(0, 240)) : null,
          (t.cwe || []).length ? h('div', { class: 'small muted' }, t.cwe.join(', ')) : null),
        h('td', { class: 'small mono' }, where, t.commit ? h('div', { class: 'muted' }, '@ ' + short(t.commit)) : null),
        h('td', {}, t.category !== 'secret' ? h('span', { class: 'muted small' }, 'n/a (not a secret)')
          : t.batman ? h('button', { class: 'badge chip ok', type: 'button', title: 'Open in Findings', onclick: () => { filter.q = t.batman; filter.sev = new Set(SEV); filter.status = ''; filter.conf = ''; filter.cat = ''; show('findings'); } }, 'also found')
            : badge('only this scanner', 'warn'))));
    });
  };
  draw();
}

function tabFiltered(p, job, data) {
  const rows = Object.entries(data.filtered || {}).sort((a, b) => b[1].count - a[1].count);
  p.appendChild(h('div', { class: 'card' }, h('h3', {}, 'False positives filtered'),
    h('p', { class: 'small muted' }, 'Everything below was dismissed on purpose. If you disagree with a reason, re-check those locations by hand.'),
    rows.length ? h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Reason', 'Count', 'Example locations'].map((x) => h('th', {}, x)))),
      h('tbody', {}, rows.map(([k, d]) => h('tr', {}, h('td', {}, k), h('td', { class: 'num' }, String(d.count)), h('td', { class: 'mono' }, d.examples.join(', ')))))))
      : h('p', { class: 'muted' }, 'Nothing was filtered.')));
}

function tabGaps(p, job, data) {
  p.appendChild(h('div', { class: 'card' }, h('h3', {}, 'Areas that could not be fully verified'), h('ul', {}, (data.unverified || []).map((u) => h('li', {}, u)))));
}

async function tabRaw(p, job) {
  const dl = (name, label) => h('a', { class: 'btn', href: '/api/jobs/' + job.id + '/download/' + name, download: 'batman-' + job.id + '-' + name }, label);
  p.appendChild(h('div', { class: 'card' }, h('h3', {}, 'Downloads'),
    h('div', { class: 'row' }, dl('report.md', 'Report (Markdown)'), dl('reproduce.md', 'Steps to reproduce'), dl('findings.json', 'Findings (JSON)'), dl('findings.sarif', 'SARIF'), dl('run.log', 'Run log')),
    h('p', { class: 'small muted' }, 'Reports hold locations and redacted evidence. Treat them as confidential.')));
  const box = h('pre', { class: 'log' }, 'Loading...');
  p.appendChild(h('div', { class: 'card' }, h('h3', {}, 'report.md'), box));
  try {
    const r = await fetch('/api/jobs/' + job.id + '/download/report.md', { credentials: 'same-origin' });
    box.textContent = r.ok ? await r.text() : 'Report not available';
  } catch (e) { box.textContent = 'Could not load: ' + e.message; }
}

// ---------------------------------------------------------------- rules / manual
async function renderRules(v) {
  v.appendChild(h('h2', {}, 'Detection rules'));
  const holder = h('div', {}); v.appendChild(holder);
  try {
    const { rules } = await api('GET', '/rules');
    const q = h('input', { type: 'text', placeholder: 'Filter rules...', 'aria-label': 'Filter rules' });
    const tbody = h('tbody');
    const draw = () => {
      clear(tbody);
      const n = q.value.toLowerCase();
      rules.filter((r) => !n || (r.id + ' ' + r.type).toLowerCase().includes(n)).forEach((r) => tbody.appendChild(h('tr', {}, h('td', { class: 'mono' }, r.id), h('td', {}, badge(r.severity, r.severity)), h('td', {}, r.confidence), h('td', {}, r.type))));
    };
    q.addEventListener('input', draw); draw();
    holder.appendChild(h('p', { class: 'muted' }, rules.length + ' rules. Severity and confidence are the defaults; context (test/docs paths, validators, pairing) can raise or lower them per finding.'));
    holder.appendChild(q);
    holder.appendChild(h('div', { class: 'card tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Rule', 'Severity', 'Confidence', 'What it detects'].map((x) => h('th', {}, x)))), tbody)));
  } catch (e) { holder.appendChild(h('p', { class: 'err' }, e.message)); }
}
async function renderManual(v) {
  try { const m = await api('GET', '/manual'); v.appendChild(renderMarkdown(m.markdown)); }
  catch (e) { v.appendChild(h('p', { class: 'err' }, e.message)); }
}

// ---------------------------------------------------------------- boot
function applyTheme(t) {
  S.theme = t; document.documentElement.setAttribute('data-theme', t);
  try { localStorage.setItem('batman-theme', t); } catch (_) { /* storage may be blocked */ }
}
(async function boot() {
  let saved = null;
  try { saved = localStorage.getItem('batman-theme'); } catch (_) { /* ignore */ }
  applyTheme(saved === 'light' ? 'light' : 'dark');
  $('#theme').addEventListener('click', () => applyTheme(S.theme === 'dark' ? 'light' : 'dark'));
  $('#btn-demo').addEventListener('click', () => startSpecial('/demo', 'Demo'));
  $('#btn-selftest').addEventListener('click', () => startSpecial('/selftest', 'Self-test'));
  await loadDoctor();
  window.addEventListener('hashchange', route);
  route();
})();
