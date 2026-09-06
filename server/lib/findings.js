/**
 * Finding model, severity taxonomy, and report scoring.
 *
 * A finding is only useful if the person reading it can act on it. Many users
 * of this tool are developers, not security specialists, so every finding is
 * required to carry four things: what was observed (evidence), what it means in
 * plain language (impact), what to do about it (remediation), and where to read
 * more (references). Checks that cannot supply those should not raise a finding.
 */

/** Ordered most severe first; `weight` drives the overall score. */
export const SEVERITY = {
  critical: { id: 'critical', label: 'Critical', rank: 0, weight: 40 },
  high: { id: 'high', label: 'High', rank: 1, weight: 20 },
  medium: { id: 'medium', label: 'Medium', rank: 2, weight: 10 },
  low: { id: 'low', label: 'Low', rank: 3, weight: 4 },
  info: { id: 'info', label: 'Informational', rank: 4, weight: 0 },
};

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

/**
 * How sure the scanner is. Surfaced in the UI because passive checks
 * legitimately cannot confirm everything from the outside, and telling the user
 * which findings need eyeballs is more honest than pretending all are certain.
 */
export const CONFIDENCE = {
  high: { id: 'high', label: 'High', note: 'Directly observed in the response.' },
  medium: {
    id: 'medium',
    label: 'Medium',
    note: 'Strongly indicated, but context could make it acceptable.',
  },
  low: {
    id: 'low',
    label: 'Low',
    note: 'Heuristic match. Verify manually before acting.',
  },
};

/**
 * How attackers commonly exploit each class of weakness, in plain language.
 *
 * A finding tells the reader what is wrong and how to fix it; this tells them
 * *why an attacker cares* — the concrete way the weakness is turned into a real
 * compromise. Keyed by check id so every finding gets a relevant explanation
 * without each check having to repeat one, and any finding may override it with
 * a more specific `exploitation` string when the generic line is too broad.
 *
 * These are educational descriptions of well-known attack patterns, written for
 * a defender deciding how urgently to act. They name techniques, not payloads.
 */
export const EXPLOITATION_BY_CHECK = {
  'security-headers':
    'Missing hardening headers are rarely the whole attack — they are the multiplier. Attackers chain ' +
    'them: without a Content-Security-Policy a single reflected value becomes working cross-site scripting; ' +
    'without X-Frame-Options / frame-ancestors they overlay your page in an invisible iframe and trick users ' +
    'into clicking (clickjacking); without HSTS they downgrade the first request to HTTP and sit in the middle ' +
    'of the session on public Wi-Fi. Scanners flag these because they turn a survivable bug into a stolen session.',
  tls:
    'Weak transport security is exploited by getting between the user and the server — a coffee-shop network, ' +
    'a compromised router, a hostile ISP. With TLS 1.0/1.1 or weak ciphers an attacker downgrades and decrypts ' +
    'the traffic; with an expired or mismatched certificate they present their own and users click through the ' +
    'warning; without HTTP-to-HTTPS redirection they simply keep the victim on plaintext and read cookies and ' +
    'form posts as they pass by.',
  cookies:
    'Session cookies are the prize. A cookie without HttpOnly is readable by any injected script, so an attacker ' +
    'who lands even a small XSS steals the session outright; without Secure it is sent over plaintext HTTP and ' +
    'sniffed on a shared network; without SameSite it rides along on cross-site requests so an attacker\'s page ' +
    'acts as the logged-in victim (CSRF). A stolen session cookie is replayed to log in as the user with no ' +
    'password at all.',
  'content-security':
    'Mixed content and unverified third-party scripts hand attackers a foothold inside a trusted page. A script ' +
    'loaded over HTTP, or from a CDN without Subresource Integrity, can be swapped in transit or at the source ' +
    'for a malicious version that runs with your origin\'s privileges — reading the DOM, exfiltrating form data, ' +
    'and skimming payment fields (the mechanism behind Magecart card-skimming). A password field posted over ' +
    'HTTP is simply captured on the wire.',
  cors:
    'A permissive CORS policy lets an attacker\'s website read responses meant only for the logged-in user. When ' +
    'the server reflects any Origin and allows credentials, a malicious page the victim visits makes authenticated ' +
    'requests to your API in the victim\'s browser and reads the results — account data, tokens, everything the ' +
    'user can see — then ships them to the attacker. Reflected origins and wildcards are exactly what these pages ' +
    'look for.',
  'information-disclosure':
    'Leaked version banners, stack traces, and internal paths are the reconnaissance step of a real attack. ' +
    'Attackers fingerprint the exact framework and version, then look up known CVEs and public exploits for it; ' +
    'stack traces reveal file paths, queries, and library internals that shape a working payload; internal IPs ' +
    'and hostnames map the network for the next hop. None of it is the breach by itself — it is how attackers ' +
    'turn guesswork into a targeted exploit.',
  'exposed-files':
    'An exposed secret file is game over with no skill required — attackers run crawlers that request thousands ' +
    'of these well-known paths across the whole internet, and a readable .env, .git, backup, or credentials file ' +
    'is scooped up and monetised within hours. From a leaked .env they log straight into the database and forge ' +
    'session tokens; from an exposed .git they rebuild the source and mine its history for more secrets. This is ' +
    'one of the most common ways sites are breached at scale.',
  'directory-listing':
    'An open directory listing removes the guesswork attackers usually need. Instead of brute-forcing filenames ' +
    'they read the index and download whatever is there — backups, database exports, source archives, credentials, ' +
    'customer files — directly. Automated tools spider these listings recursively, so one browsable folder often ' +
    'exposes far more than the single file an operator forgot to protect.',
  'dns-email':
    'Missing SPF, DKIM, and DMARC let anyone send mail that appears to come from your domain. Attackers use this ' +
    'for convincing phishing and business-email-compromise — invoices, password resets, and "urgent" requests ' +
    'from your own domain that pass basic checks and reach inboxes. Because the mail genuinely carries your domain ' +
    'name, staff, customers, and spam filters are all far more likely to trust it.',
  'active-injection':
    'Injection flaws are exploited directly and at scale. A reflected XSS becomes a crafted link or a planted ' +
    'comment that runs the attacker\'s JavaScript in a victim\'s authenticated session — stealing cookies, acting ' +
    'as the user, or rewriting the page to harvest credentials. SQL injection is escalated with automated tools ' +
    '(sqlmap and the like) to dump whole databases, bypass logins, and in many setups run commands on the host. ' +
    'Template injection is walked up to full remote code execution. These are among the most weaponised bugs on ' +
    'the web.',
  'active-traversal':
    'Path traversal and local file inclusion are exploited by walking straight out of the intended directory to ' +
    'read whatever the server process can — /etc/passwd to enumerate users, application config and .env for ' +
    'database and cloud credentials, source code to find more bugs, private keys for direct server access. Where ' +
    'the included file is executed rather than just read (log poisoning, PHP wrappers, uploaded content), ' +
    'attackers chain it into remote code execution and take over the host.',
  'active-redirect':
    'Open redirects are the trust-borrowing step in phishing and token theft. Attackers send a link that genuinely ' +
    'starts on your trusted domain, so it survives a careful look and passes URL filters, then bounces the victim ' +
    'to a look-alike login page that harvests credentials. The same flaw steals OAuth/SSO tokens by redirecting the ' +
    'authorization response to an attacker-controlled URL, and slips past allowlists that only check the leading ' +
    'hostname.',
  'active-methods':
    'Dangerous HTTP methods widen what an attacker can do beyond normal browsing. Unauthenticated PUT or DELETE ' +
    'lets them upload a web shell or delete content directly over HTTP, bypassing the application; TRACE is abused ' +
    'in Cross-Site Tracing to read cookies and auth headers meant to be off-limits to script. Attackers probe the ' +
    'allowed method list early because a writable endpoint is often the shortest path to running their own code.',
  'active-headers':
    'Header-injection flaws let an attacker control parts of the response the application never meant to expose. ' +
    'Host-header injection poisons the absolute links a site generates — most damagingly password-reset emails, ' +
    'whose reset link then points at the attacker\'s server and leaks the token — and poisons shared caches so ' +
    'other users are served the attacker\'s content. CRLF injection forges response headers to set cookies ' +
    '(session fixation), poison caches, and in some clients split the response to inject a body.',
  'active-content-discovery':
    'Content discovery — forced browsing — is one of the first things an attacker does, using wordlist tools ' +
    '(gobuster, dirbuster, ffuf, feroxbuster) that fire thousands of common paths a second. Anything that answers ' +
    'reveals attack surface the site never linked: admin panels to brute-force or bypass, backup and archive files ' +
    'to download wholesale, source and VCS metadata to mine for secrets, and staging or debug endpoints with the ' +
    'guardrails off. Finding the unlinked page is usually the step that turns a locked front door into an open ' +
    'side one.',
  'active-auth-bruteforce':
    'With no rate limiting, lockout, or CAPTCHA on a login endpoint, attackers automate the guessing. Credential ' +
    'stuffing replays millions of username/password pairs leaked from other breaches — and because people reuse ' +
    'passwords, a percentage always work; password spraying tries a few common passwords across many accounts to ' +
    'stay under per-account limits. Both run with off-the-shelf tools at high speed, and an endpoint that answers ' +
    'every attempt the same way with no throttling is exactly what makes them cheap and effective.',
};

/**
 * The attacker's-eye explanation for a check, or null when none applies (the
 * scan's own summary/informational notes are not weaknesses to exploit).
 */
export function exploitationFor(check) {
  return EXPLOITATION_BY_CHECK[check] || null;
}

let sequence = 0;

/**
 * Create a normalized finding.
 *
 * @param {object} spec
 * @param {string} spec.check        id of the check that produced this
 * @param {string} spec.title        short, specific headline
 * @param {keyof SEVERITY} spec.severity
 * @param {string} spec.impact       plain-language "why this matters"
 * @param {string} spec.remediation  concrete fix, ideally copy-pasteable
 * @param {Array<{title: string, url: string}>} [spec.references]
 * @param {string} [spec.evidence]   raw observation backing the finding
 * @param {keyof CONFIDENCE} [spec.confidence]
 * @param {string} [spec.exploitation] how attackers weaponise this; falls back
 *   to the per-check description when omitted
 */
export function createFinding(spec) {
  const severity = SEVERITY[spec.severity];
  if (!severity) throw new Error(`Unknown severity "${spec.severity}" in check "${spec.check}".`);

  const confidence = CONFIDENCE[spec.confidence || 'high'];
  if (!confidence) throw new Error(`Unknown confidence "${spec.confidence}".`);

  sequence += 1;
  return {
    id: `${spec.check}-${sequence}`,
    check: spec.check,
    title: spec.title,
    severity: severity.id,
    severityLabel: severity.label,
    severityRank: severity.rank,
    confidence: confidence.id,
    confidenceLabel: confidence.label,
    impact: spec.impact,
    // "How attackers exploit this": explicit override, else the per-check
    // default, else null (the report omits the section when there is none).
    exploitation: spec.exploitation || EXPLOITATION_BY_CHECK[spec.check] || null,
    remediation: spec.remediation,
    evidence: spec.evidence ? truncateEvidence(spec.evidence) : null,
    target: spec.target || null,
    references: spec.references || [],
  };
}

/** Evidence is shown verbatim in the UI; keep it readable and bounded. */
function truncateEvidence(value, limit = 600) {
  const text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  const collapsed = text.replace(/\r\n/g, '\n').trimEnd();
  return collapsed.length > limit ? `${collapsed.slice(0, limit)}\n… (truncated)` : collapsed;
}

/** Sort by severity, then by confidence, then alphabetically for stability. */
export function sortFindings(findings) {
  const confidenceRank = { high: 0, medium: 1, low: 2 };
  return [...findings].sort(
    (a, b) =>
      a.severityRank - b.severityRank ||
      confidenceRank[a.confidence] - confidenceRank[b.confidence] ||
      a.title.localeCompare(b.title),
  );
}

export function countBySeverity(findings) {
  const counts = Object.fromEntries(SEVERITY_ORDER.map((key) => [key, 0]));
  for (const finding of findings) counts[finding.severity] += 1;
  return counts;
}

/**
 * Reduce the findings to a 0-100 score and a letter grade.
 *
 * Deliberately simple and transparent: each finding subtracts its severity
 * weight, with repeats of the same severity discounted so that ten missing
 * headers do not read as catastrophically as one exposed credential file.
 * Informational findings never move the score.
 */
export function scoreFindings(findings) {
  const counts = countBySeverity(findings);
  let deductions = 0;

  for (const key of SEVERITY_ORDER) {
    const { weight } = SEVERITY[key];
    if (!weight) continue;
    for (let i = 0; i < counts[key]; i += 1) {
      // First occurrence costs full weight; each subsequent one costs less.
      deductions += weight / (1 + i * 0.6);
    }
  }

  const score = Math.max(0, Math.min(100, Math.round(100 - deductions)));
  return { score, grade: gradeFor(score), counts };
}

function gradeFor(score) {
  if (score >= 95) return 'A+';
  if (score >= 90) return 'A';
  if (score >= 85) return 'A-';
  if (score >= 80) return 'B+';
  if (score >= 75) return 'B';
  if (score >= 70) return 'B-';
  if (score >= 65) return 'C+';
  if (score >= 60) return 'C';
  if (score >= 55) return 'C-';
  if (score >= 50) return 'D+';
  if (score >= 45) return 'D';
  if (score >= 40) return 'D-';
  return 'F';
}

/** Reference links reused across checks, kept in one place so they stay current. */
export const REF = {
  owaspSecureHeaders: {
    title: 'OWASP Secure Headers Project',
    url: 'https://owasp.org/www-project-secure-headers/',
  },
  owaspTop10: { title: 'OWASP Top 10', url: 'https://owasp.org/www-project-top-ten/' },
  owaspMisconfig: {
    title: 'OWASP Top 10 A05: Security Misconfiguration',
    url: 'https://owasp.org/Top10/A05_2021-Security_Misconfiguration/',
  },
  owaspCheatSheets: {
    title: 'OWASP Cheat Sheet Series',
    url: 'https://cheatsheetseries.owasp.org/',
  },
  owaspTls: {
    title: 'OWASP Transport Layer Security Cheat Sheet',
    url: 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
  },
  owaspSessionMgmt: {
    title: 'OWASP Session Management Cheat Sheet',
    url: 'https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html',
  },
  owaspCsp: {
    title: 'OWASP Content Security Policy Cheat Sheet',
    url: 'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html',
  },
  owaspClickjacking: {
    title: 'OWASP Clickjacking Defense Cheat Sheet',
    url: 'https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html',
  },
  owaspErrorHandling: {
    title: 'OWASP Error Handling Cheat Sheet',
    url: 'https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html',
  },
  owaspAuth: {
    title: 'OWASP Authentication Cheat Sheet',
    url: 'https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html',
  },
  owaspCredentialStuffing: {
    title: 'OWASP Credential Stuffing Prevention Cheat Sheet',
    url: 'https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html',
  },
  owaspForcedBrowsing: {
    title: 'OWASP WSTG: Enumerate Applications and Forced Browsing',
    url: 'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information',
  },
  owaspAccessControl: {
    title: 'OWASP Top 10 A01: Broken Access Control',
    url: 'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
  },
  mozillaWebSecurity: {
    title: 'Mozilla Web Security Guidelines',
    url: 'https://infosec.mozilla.org/guidelines/web_security',
  },
  mozillaTls: {
    title: 'Mozilla Server Side TLS Configuration',
    url: 'https://wiki.mozilla.org/Security/Server_Side_TLS',
  },
  mdnCsp: {
    title: 'MDN: Content-Security-Policy',
    url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy',
  },
  mdnHsts: {
    title: 'MDN: Strict-Transport-Security',
    url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
  },
  mdnCookies: {
    title: 'MDN: Set-Cookie',
    url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie',
  },
  mdnSameSite: {
    title: 'MDN: SameSite cookies',
    url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite',
  },
  mdnCors: {
    title: 'MDN: Cross-Origin Resource Sharing (CORS)',
    url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS',
  },
  mdnSri: {
    title: 'MDN: Subresource Integrity',
    url: 'https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity',
  },
  mdnMixedContent: {
    title: 'MDN: Mixed content',
    url: 'https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content',
  },
  mdnReferrerPolicy: {
    title: 'MDN: Referrer-Policy',
    url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy',
  },
  mdnPermissionsPolicy: {
    title: 'MDN: Permissions-Policy',
    url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy',
  },
  mdnXcto: {
    title: 'MDN: X-Content-Type-Options',
    url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options',
  },
  mdnXfo: {
    title: 'MDN: X-Frame-Options',
    url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options',
  },
  mdnCoop: {
    title: 'MDN: Cross-Origin-Opener-Policy',
    url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy',
  },
  hstsPreload: { title: 'HSTS Preload List', url: 'https://hstspreload.org/' },
  robotsSpec: {
    title: 'MDN: robots.txt',
    url: 'https://developer.mozilla.org/en-US/docs/Glossary/Robots.txt',
  },
  securityTxt: { title: 'security.txt (RFC 9116)', url: 'https://securitytxt.org/' },
  dmarc: {
    title: 'RFC 7489: DMARC',
    url: 'https://datatracker.ietf.org/doc/html/rfc7489',
  },
  spf: { title: 'RFC 7208: Sender Policy Framework', url: 'https://datatracker.ietf.org/doc/html/rfc7208' },
};
