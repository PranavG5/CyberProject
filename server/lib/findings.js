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
