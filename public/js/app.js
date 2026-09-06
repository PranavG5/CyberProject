/**
 * Sentinel UI.
 *
 * Two things drive the shape of this file:
 *
 *  1. Findings carry evidence copied verbatim out of the scanned site's
 *     responses. That is attacker-influenced content, so the report is built
 *     with createElement and textContent throughout. There is no innerHTML in
 *     this file, and there should never be: a scanner that XSSes its own
 *     operator when it reports someone else's XSS would be a poor tool.
 *
 *  2. The authorization gate is enforced here for immediate feedback and again
 *     on the server, which is the copy that actually matters.
 */

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const SEVERITY_LABELS = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

const state = {
  report: null,
  activeFilters: new Set(SEVERITIES),
  scanning: false,
  source: null,
  /**
   * Whether this instance can scan local addresses. Read from the server
   * rather than assumed: on a hosted deployment local targets are refused, so
   * waiving the authorization gate for them would only produce a confusing
   * error after the fact.
   */
  localMode: false,
  /** Whether active (intrusive) testing is permitted and on which terms. */
  activeAllowed: false,
  /** Ids of the active check tier, so they can be added when active is on. */
  activeCheckIds: [],
  activeNeedsVerification: false,
  /** Whether this instance makes callers prove they control a domain. */
  requireVerification: false,
  /** Domains this browser has already proven, from the signed grant cookie. */
  grantedDomains: [],
  /** The scan to resume once verification succeeds. */
  pendingScan: null,
};

const el = {
  form: document.getElementById('scan-form'),
  url: document.getElementById('target-url'),
  authorized: document.getElementById('authorized'),
  consent: document.querySelector('[data-consent]'),
  consentNote: document.getElementById('consent-note'),
  sharedNote: document.getElementById('shared-note'),
  activeToggle: document.querySelector('[data-active-toggle]'),
  activeMode: document.getElementById('active-mode'),
  activeGateNote: document.getElementById('active-gate-note'),
  scanButton: document.getElementById('scan-button'),
  scanLabel: document.querySelector('[data-scan-label]'),
  formError: document.getElementById('form-error'),
  checkToggles: document.getElementById('check-toggles'),
  verifyPanel: document.getElementById('verify-panel'),
  verifyDomain: document.getElementById('verify-domain'),
  verifyDnsName: document.getElementById('verify-dns-name'),
  verifyDnsValue: document.getElementById('verify-dns-value'),
  verifyFilePath: document.getElementById('verify-file-path'),
  verifyFileContents: document.getElementById('verify-file-contents'),
  verifyCheck: document.getElementById('verify-check'),
  verifyCancel: document.getElementById('verify-cancel'),
  verifyLabel: document.querySelector('[data-verify-label]'),
  verifyMessage: document.getElementById('verify-message'),
  suggestions: document.getElementById('suggestions'),
  suggestionList: document.getElementById('suggestion-list'),

  progressPanel: document.getElementById('progress-panel'),
  progressTarget: document.getElementById('progress-target'),
  progressList: document.getElementById('progress-list'),
  progressStatus: document.getElementById('progress-status'),
  progressBar: document.getElementById('progress-bar'),
  progressFill: document.getElementById('progress-fill'),

  reportPanel: document.getElementById('report-panel'),
  reportTarget: document.getElementById('report-target'),
  reportMeta: document.getElementById('report-meta'),
  reportDisclaimer: document.getElementById('report-disclaimer'),
  gradeRing: document.getElementById('grade-ring'),
  gradeLetter: document.getElementById('grade-letter'),
  gradeScore: document.getElementById('grade-score'),
  chips: document.getElementById('severity-chips'),
  findings: document.getElementById('findings'),

  downloadJson: document.getElementById('download-json'),
  downloadMarkdown: document.getElementById('download-markdown'),
  copyMarkdown: document.getElementById('copy-markdown'),
  newScan: document.getElementById('new-scan'),
  themeToggle: document.getElementById('theme-toggle'),
};

/* ---------------------------------------------------------------- helpers */

function node(tag, { className, text, attrs } = {}, children = []) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  if (attrs) for (const [key, value] of Object.entries(attrs)) element.setAttribute(key, value);
  for (const child of children) if (child) element.append(child);
  return element;
}

function clear(element) {
  while (element.firstChild) element.removeChild(element.firstChild);
}

function showError(message) {
  el.formError.textContent = message;
  el.formError.hidden = false;
}

function hideError() {
  el.formError.hidden = true;
  el.formError.textContent = '';
}

/* ------------------------------------------------------------ consent gate */

/**
 * Recognise a target on the user's own machine.
 *
 * Deliberately generous: this only decides whether to ask the authorization
 * question, and the server makes the real decision again with the full address
 * checks. Being wrong here shows an unnecessary checkbox at worst.
 */
function looksLocal(value) {
  if (!state.localMode) return false;

  const host = String(value)
    .trim()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
    .split(/[/?#]/)[0]
    .replace(/:\d+$/, '')
    .replace(/^\[|\]$/g, '')
    .toLowerCase();

  if (!host) return false;
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  if (host === '::1' || host === '0.0.0.0') return true;
  if (/\.(local|internal|test|localdomain)$/.test(host)) return true;
  if (/^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(host)) return true;
  return false;
}

/**
 * A local target needs no authorization statement: you cannot lack permission
 * to scan your own machine. Asking anyway is how consent prompts become
 * something people click through without reading.
 */
function syncConsent() {
  const local = looksLocal(el.url.value);
  const ok = local || el.authorized.checked;

  el.scanButton.disabled = !ok || state.scanning;
  el.consent.dataset.invalid = 'false';
  el.consent.dataset.waived = String(local);
  el.consentNote.hidden = !local;
  el.authorized.required = !local;

  if (ok) hideError();
}

el.authorized.addEventListener('change', syncConsent);
el.url.addEventListener('input', syncConsent);

/* ------------------------------------------------------------ check picker */

async function loadChecks() {
  try {
    const response = await fetch('/api/checks');
    const { checks, activeChecks } = await response.json();
    state.activeCheckIds = (activeChecks || []).map((c) => c.id);
    clear(el.checkToggles);
    for (const check of checks) {
      const input = node('input', {
        attrs: { type: 'checkbox', value: check.id, id: `check-${check.id}`, checked: 'checked' },
      });
      input.checked = true;
      const label = node('label', { className: 'check-toggle', attrs: { for: `check-${check.id}` } }, [
        input,
        node('span', { text: check.title, attrs: { title: check.description } }),
      ]);
      el.checkToggles.append(label);
    }
  } catch {
    el.checkToggles.append(node('p', { className: 'help', text: 'Could not load the check list.' }));
  }
}

/**
 * Offer whatever is already running on this machine as a one-click target.
 * Typing a URL is small friction, but it is the friction that sits between a
 * developer and ever running the tool at all.
 */
/** Ask the server which mode it is in before deciding what to waive. */
async function loadMode() {
  try {
    const response = await fetch('/api/health');
    const health = await response.json();
    state.localMode = health.localMode === true && health.allowPrivateTargets === true;
    state.requireVerification = health.requireVerification === true;
    state.activeAllowed = health.activeAllowed === true;
    state.activeNeedsVerification = health.activeNeedsVerification === true;
    // Only claim scans are recorded where that is actually true.
    el.sharedNote.hidden = health.hosted !== true;
    // Reveal the active toggle only where it can actually run.
    el.activeToggle.hidden = !state.activeAllowed;
    if (state.activeNeedsVerification) {
      el.activeGateNote.textContent =
        'On this shared instance, active testing runs only against domains you have verified.';
      el.activeGateNote.hidden = false;
    }
  } catch {
    state.localMode = false; // Fail closed: ask for authorization.
  }
  syncConsent();

  if (state.requireVerification) await refreshGrants();
}

/** Load the list of domains this browser has already proven. */
async function refreshGrants() {
  try {
    const response = await fetch('/api/verify/status');
    const status = await response.json();
    state.grantedDomains = Array.isArray(status.domains) ? status.domains : [];
  } catch {
    state.grantedDomains = [];
  }
}

/* -------------------------------------------------------- verification flow */

function showVerifyMessage(text, tone) {
  el.verifyMessage.textContent = text;
  el.verifyMessage.dataset.tone = tone;
  el.verifyMessage.hidden = false;
}

function renderChallenge(challenge) {
  el.verifyDomain.textContent = challenge.domain;
  el.verifyDnsName.textContent = challenge.dns.name;
  el.verifyDnsValue.textContent = challenge.dns.value;
  el.verifyFilePath.textContent = challenge.file.path;
  el.verifyFileContents.textContent = challenge.file.contents;
  el.verifyMessage.hidden = true;
  el.verifyPanel.hidden = false;
  el.verifyPanel.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

/**
 * Ask the server what this target would require.
 *
 * Done before opening the event stream rather than after: EventSource surfaces
 * an HTTP error as a bare onerror with no access to the response body, so a
 * 403 carrying the challenge would arrive as an unexplained connection failure.
 *
 * @returns {Promise<boolean>} true when the scan may proceed
 */
async function ensureVerified(url) {
  if (!state.requireVerification) return true;

  let response;
  try {
    response = await fetch(`/api/verify/challenge?url=${encodeURIComponent(url)}`);
  } catch {
    showError('Could not reach the scanner. It may be offline or still starting up.');
    return false;
  }

  let data;
  try {
    data = await response.json();
  } catch {
    // A non-JSON body means the request never reached the scanner at all — a
    // platform 404 or error page rather than anything this code produced.
    // Saying so beats a generic "could not reach", which sent a real
    // deployment-routing bug looking for causes in the wrong place.
    showError(
      `The verification endpoint returned HTTP ${response.status} with a non-JSON response, ` +
        'which means the request never reached the scanner. The deployment is likely misrouted.',
    );
    return false;
  }

  if (!response.ok) {
    showError(
      [data.error || `Verification failed (HTTP ${response.status}).`, data.operatorHint]
        .filter(Boolean)
        .join('\n\n'),
    );
    return false;
  }

  const challenge = data.challenge;

  if (state.grantedDomains.includes(challenge.domain)) return true;

  state.pendingScan = url;
  renderChallenge(challenge);
  return false;
}

async function runVerification() {
  if (!state.pendingScan) return;

  el.verifyCheck.disabled = true;
  el.verifyLabel.textContent = 'Checking…';

  try {
    const response = await fetch('/api/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: state.pendingScan }),
    });
    const data = await response.json();

    if (data.verified) {
      showVerifyMessage(`Verified ${data.domain} via ${data.method}. Starting the scan…`, 'success');
      await refreshGrants();
      const url = state.pendingScan;
      state.pendingScan = null;
      setTimeout(() => {
        el.verifyPanel.hidden = true;
        startScan(url, selectedChecks());
      }, 700);
      return;
    }

    showVerifyMessage(data.error || 'Verification did not succeed yet.', 'error');
  } catch {
    showVerifyMessage('Could not reach the verification service.', 'error');
  } finally {
    el.verifyCheck.disabled = false;
    el.verifyLabel.textContent = 'I\u2019ve done it \u2014 check now';
  }
}

el.verifyCheck.addEventListener('click', runVerification);
el.verifyCancel.addEventListener('click', () => {
  state.pendingScan = null;
  el.verifyPanel.hidden = true;
});

// One delegated handler for every copy button in the panel.
el.verifyPanel.addEventListener('click', async (event) => {
  const button = event.target.closest('.copy');
  if (!button) return;
  const source = document.getElementById(button.dataset.copy);
  if (!source) return;
  try {
    await navigator.clipboard.writeText(source.textContent);
    const original = button.textContent;
    button.textContent = 'Copied';
    setTimeout(() => {
      button.textContent = original;
    }, 1400);
  } catch {
    showVerifyMessage('Could not copy. Select the text manually.', 'error');
  }
});

async function loadSuggestions() {
  try {
    const response = await fetch('/api/detect');
    const { targets } = await response.json();
    if (!targets?.length) return;

    clear(el.suggestionList);
    for (const target of targets) {
      const button = node('button', {
        className: 'suggestion',
        attrs: { type: 'button', title: target.hint },
      }, [
        node('span', { text: target.url }),
        node('span', { className: 'suggestion-hint', text: target.hint }),
      ]);
      button.addEventListener('click', () => {
        el.url.value = target.url;
        // Setting .value programmatically fires no input event, so the consent
        // gate would not re-evaluate on its own.
        syncConsent();
        el.url.focus();
      });
      el.suggestionList.append(button);
    }
    el.suggestions.hidden = false;
  } catch {
    /* Detection is a convenience; its absence changes nothing. */
  }
}

function selectedChecks() {
  return [...el.checkToggles.querySelectorAll('input:checked')].map((input) => input.value);
}

/* ---------------------------------------------------------------- progress */

function resetProgress(target, checks) {
  el.progressPanel.hidden = false;
  el.progressTarget.textContent = target;
  el.progressStatus.textContent = 'Starting…';
  el.progressFill.style.width = '0%';
  el.progressBar.setAttribute('aria-valuenow', '0');
  clear(el.progressList);

  for (const check of checks) {
    const item = node('li', {
      className: 'progress-item',
      attrs: { 'data-state': 'pending', 'data-check': check.id },
    }, [
      node('span', { className: 'status-dot', attrs: { 'aria-hidden': 'true' } }),
      node('span', { text: check.title }),
      node('span', { className: 'progress-count' }),
    ]);
    el.progressList.append(item);
  }
}

function updateProgress(checkId, stateName, detail) {
  const item = el.progressList.querySelector(`[data-check="${CSS.escape(checkId)}"]`);
  if (!item) return;
  item.dataset.state = stateName;
  const count = item.querySelector('.progress-count');
  if (detail !== undefined) count.textContent = detail;
  if (stateName === 'done') item.querySelector('.status-dot').textContent = '✓';
}

function advanceBar(index, total) {
  const pct = Math.round(((index + 1) / total) * 100);
  el.progressFill.style.width = `${pct}%`;
  el.progressBar.setAttribute('aria-valuenow', String(pct));
}

/* ------------------------------------------------------------------ report */

function gradeBand(score) {
  if (score >= 85) return 'good';
  if (score >= 60) return 'fair';
  return 'poor';
}

function renderSummary(report) {
  const { summary, target, meta } = report;

  el.reportTarget.textContent = target.finalUrl || target.url;
  el.gradeLetter.textContent = summary.grade;
  el.gradeScore.textContent = `${summary.score}/100`;
  el.gradeRing.dataset.band = gradeBand(summary.score);

  const parts = [
    `${summary.total} finding${summary.total === 1 ? '' : 's'}`,
    `${summary.actionable} actionable`,
    `${meta.requestsIssued} requests`,
    `${(meta.durationMs / 1000).toFixed(1)}s`,
  ];
  if (target.addresses?.length) parts.push(`resolved to ${target.addresses.join(', ')}`);
  el.reportMeta.textContent = parts.join(' · ');
  el.reportDisclaimer.textContent = meta.disclaimer;

  clear(el.chips);
  for (const severity of SEVERITIES) {
    const count = summary.counts[severity] || 0;
    const chip = node('button', {
      className: 'chip',
      attrs: {
        type: 'button',
        'data-severity': severity,
        'aria-pressed': String(state.activeFilters.has(severity)),
      },
    }, [
      node('span', { className: 'chip-dot', attrs: { 'aria-hidden': 'true' } }),
      node('span', { text: `${SEVERITY_LABELS[severity]} ${count}` }),
    ]);
    chip.disabled = count === 0;
    chip.addEventListener('click', () => {
      if (state.activeFilters.has(severity)) state.activeFilters.delete(severity);
      else state.activeFilters.add(severity);
      chip.setAttribute('aria-pressed', String(state.activeFilters.has(severity)));
      renderFindings(report);
    });
    el.chips.append(chip);
  }
}

function renderFinding(finding) {
  const details = node('details', {
    className: 'finding',
    attrs: { 'data-severity': finding.severity },
  });

  const summary = node('summary', { className: 'finding-summary' }, [
    node('span', {
      className: 'badge',
      text: SEVERITY_LABELS[finding.severity],
      attrs: { 'data-severity': finding.severity },
    }),
    node('span', { className: 'finding-title', text: finding.title }),
    node('span', { className: 'finding-confidence', text: `${finding.confidenceLabel} confidence` }),
    node('span', { className: 'chevron', text: '›', attrs: { 'aria-hidden': 'true' } }),
  ]);

  const body = node('div', { className: 'finding-body' });

  if (finding.target) {
    body.append(
      node('div', { className: 'finding-section' }, [
        node('h4', { text: 'Location' }),
        node('p', { className: 'location', text: finding.target }),
      ]),
    );
  }

  body.append(
    node('div', { className: 'finding-section' }, [
      node('h4', { text: 'Why this matters' }),
      node('p', { text: finding.impact }),
    ]),
  );

  if (finding.exploitation) {
    body.append(
      node('div', { className: 'finding-section' }, [
        node('h4', { text: 'How attackers exploit this' }),
        node('p', { text: finding.exploitation }),
      ]),
    );
  }

  if (finding.evidence) {
    body.append(
      node('div', { className: 'finding-section' }, [
        node('h4', { text: 'What we observed' }),
        node('pre', { className: 'evidence', text: finding.evidence }),
      ]),
    );
  }

  body.append(
    node('div', { className: 'finding-section' }, [
      node('h4', { text: 'How to fix it' }),
      node('pre', { className: 'remediation', text: finding.remediation }),
    ]),
  );

  if (finding.references?.length) {
    const list = node('ul', { className: 'reference-list' });
    for (const reference of finding.references) {
      // Only http(s) links are rendered, so a crafted reference cannot become
      // a javascript: URL.
      let safeHref = null;
      try {
        const parsed = new URL(reference.url);
        if (parsed.protocol === 'https:' || parsed.protocol === 'http:') safeHref = parsed.toString();
      } catch {
        safeHref = null;
      }
      if (!safeHref) continue;
      list.append(
        node('li', {}, [
          node('a', {
            text: reference.title,
            attrs: { href: safeHref, target: '_blank', rel: 'noopener noreferrer' },
          }),
        ]),
      );
    }
    if (list.children.length) {
      body.append(node('div', { className: 'finding-section' }, [node('h4', { text: 'Learn more' }), list]));
    }
  }

  details.append(summary, body);
  // Open the findings that need attention first; leave the noise collapsed.
  if (finding.severity === 'critical' || finding.severity === 'high') details.open = true;
  return details;
}

function renderFindings(report) {
  clear(el.findings);
  const visible = report.findings.filter((finding) => state.activeFilters.has(finding.severity));

  if (!visible.length) {
    el.findings.append(
      node('p', { className: 'empty-state', text: 'No findings match the selected severities.' }),
    );
    return;
  }

  let lastSeverity = null;
  for (const finding of visible) {
    if (finding.severity !== lastSeverity) {
      lastSeverity = finding.severity;
      const count = visible.filter((f) => f.severity === finding.severity).length;
      el.findings.append(
        node('h3', {
          className: 'severity-group-title',
          text: `${SEVERITY_LABELS[finding.severity]} — ${count}`,
        }),
      );
    }
    el.findings.append(renderFinding(finding));
  }
}

function renderReport(report) {
  state.report = report;
  state.activeFilters = new Set(SEVERITIES);
  el.reportPanel.hidden = false;
  renderSummary(report);
  renderFindings(report);
  el.reportPanel.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

/* -------------------------------------------------------------- scan cycle */

function setScanning(scanning) {
  state.scanning = scanning;
  el.scanButton.disabled = scanning || !el.authorized.checked;
  el.scanLabel.textContent = scanning ? 'Scanning…' : 'Start scan';
  el.url.disabled = scanning;
}

function startScan(url, checks) {
  hideError();
  setScanning(true);
  el.reportPanel.hidden = true;

  const params = new URLSearchParams({
    url,
    authorized: String(el.authorized.checked),
  });
  const effectiveChecks = el.activeMode.checked ? [...checks, ...state.activeCheckIds] : checks;
  if (effectiveChecks.length) params.set('checks', effectiveChecks.join(','));
  if (el.activeMode.checked) params.set('active', 'true');

  const source = new EventSource(`/api/scan/stream?${params}`);
  state.source = source;

  let total = 0;

  source.onmessage = (message) => {
    let event;
    try {
      event = JSON.parse(message.data);
    } catch {
      return;
    }

    switch (event.type) {
      case 'scan:start':
        total = event.checks.length;
        resetProgress(event.target, event.checks);
        break;

      case 'scan:phase':
        el.progressStatus.textContent = event.message;
        break;

      case 'scan:resolved':
        el.progressStatus.textContent = `Resolved to ${event.addresses.join(', ')}`;
        break;

      case 'scan:baseline':
        el.progressStatus.textContent = `Baseline: HTTP ${event.status}, ${event.bytes} bytes in ${event.elapsedMs}ms`;
        break;

      case 'check:start':
        updateProgress(event.id, 'running', '');
        el.progressStatus.textContent = event.description || event.title;
        break;

      case 'check:done':
        updateProgress(event.id, 'done', event.count ? `${event.count} finding${event.count === 1 ? '' : 's'}` : 'clear');
        advanceBar(event.index ?? 0, total || 1);
        break;

      case 'check:error':
        updateProgress(event.id, 'error', 'error');
        break;

      case 'scan:limit':
        el.progressStatus.textContent = event.message;
        break;

      case 'scan:complete':
        el.progressFill.style.width = '100%';
        el.progressBar.setAttribute('aria-valuenow', '100');
        el.progressStatus.textContent = 'Scan complete.';
        renderReport(event.report);
        source.close();
        setScanning(false);
        break;

      case 'scan:error':
        if (event.code === 'ACTIVE_VERIFICATION_REQUIRED') {
          el.progressPanel.hidden = true;
          source.close();
          setScanning(false);
          // Fall back to the verification flow, then the user can re-run.
          ensureVerified(el.url.value.trim());
          break;
        }
        showError(event.message);
        el.progressPanel.hidden = true;
        source.close();
        setScanning(false);
        break;

      default:
        break;
    }
  };

  source.onerror = () => {
    if (state.scanning) {
      showError('Lost connection to the scanner. Check that the server is still running.');
      el.progressPanel.hidden = true;
    }
    source.close();
    setScanning(false);
  };
}

el.form.addEventListener('submit', (event) => {
  event.preventDefault();
  if (state.scanning) return;

  const url = el.url.value.trim();
  if (!url) {
    showError('Enter a URL to scan.');
    el.url.focus();
    return;
  }

  if (!el.authorized.checked && !looksLocal(url)) {
    el.consent.dataset.invalid = 'true';
    showError('Confirm you are authorized to test this target before scanning.');
    el.authorized.focus();
    return;
  }

  const checks = selectedChecks();
  if (!checks.length) {
    showError('Select at least one check to run.');
    return;
  }

  el.verifyPanel.hidden = true;
  const needsProof = state.requireVerification || (el.activeMode.checked && state.activeNeedsVerification);
  const gate = needsProof ? ensureVerified(url) : Promise.resolve(true);
  gate.then((ok) => {
    if (ok) startScan(url, checks);
  });
});

/* -------------------------------------------------------------- exports */

function download(filename, contents, mime) {
  const blob = new Blob([contents], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = node('a', { attrs: { href: url, download: filename } });
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function reportFilename(extension) {
  const host = state.report?.target?.hostname || 'scan';
  const stamp = new Date().toISOString().slice(0, 10);
  return `sentinel-${host}-${stamp}.${extension}`;
}

async function fetchMarkdown() {
  const response = await fetch('/api/report/markdown', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ report: state.report }),
  });
  if (!response.ok) throw new Error('Could not render the Markdown report.');
  return response.text();
}

el.downloadJson.addEventListener('click', () => {
  if (!state.report) return;
  download(reportFilename('json'), JSON.stringify(state.report, null, 2), 'application/json');
});

el.downloadMarkdown.addEventListener('click', async () => {
  if (!state.report) return;
  try {
    download(reportFilename('md'), await fetchMarkdown(), 'text/markdown');
  } catch (error) {
    showError(error.message);
  }
});

el.copyMarkdown.addEventListener('click', async () => {
  if (!state.report) return;
  try {
    await navigator.clipboard.writeText(await fetchMarkdown());
    el.copyMarkdown.textContent = 'Copied';
    setTimeout(() => {
      el.copyMarkdown.textContent = 'Copy Markdown';
    }, 1600);
  } catch {
    showError('Could not copy to the clipboard. Use "Download Markdown" instead.');
  }
});

el.newScan.addEventListener('click', () => {
  el.reportPanel.hidden = true;
  el.progressPanel.hidden = true;
  el.url.focus();
  el.url.select();
});

/* --------------------------------------------------------------- theming */

const THEME_KEY = 'sentinel-theme';

function applyTheme(theme) {
  if (theme === 'light' || theme === 'dark') {
    document.documentElement.dataset.theme = theme;
  } else {
    delete document.documentElement.dataset.theme;
  }
}

el.themeToggle.addEventListener('click', () => {
  const current = document.documentElement.dataset.theme;
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const next = current ? (current === 'dark' ? 'light' : null) : prefersDark ? 'light' : 'dark';

  if (next) {
    localStorage.setItem(THEME_KEY, next);
  } else {
    localStorage.removeItem(THEME_KEY);
  }
  applyTheme(next);
});

applyTheme(localStorage.getItem(THEME_KEY));
syncConsent();
loadMode();
loadChecks();
loadSuggestions();
