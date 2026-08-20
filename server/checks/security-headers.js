/**
 * Security response header checks.
 *
 * Reads only the headers already returned by the baseline request, so this
 * check costs no extra traffic. Missing headers are the single most common
 * finding class on real sites and the cheapest class to fix, which is why the
 * remediation strings here are written to be copy-pasteable.
 */

import { createFinding, REF } from '../lib/findings.js';
import { headerValue, parseDirectives } from '../lib/parse.js';

/** Directives whose absence meaningfully weakens a policy. */
const CSP_FALLBACK_SENSITIVE = ['script-src', 'object-src', 'base-uri', 'frame-ancestors'];

function checkCsp(headers, findings) {
  const csp = headerValue(headers, 'content-security-policy');
  const reportOnly = headerValue(headers, 'content-security-policy-report-only');

  if (!csp && !reportOnly) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: 'Missing Content-Security-Policy header',
        severity: 'medium',
        impact:
          'Content-Security-Policy is the browser-enforced allowlist of where scripts, styles, and other ' +
          'resources may load from. Without it, any cross-site scripting flaw elsewhere in the application ' +
          'has nothing standing in its way: injected script runs with the full privileges of your page, ' +
          'including access to session cookies and the ability to make authenticated requests as the user.',
        remediation:
          'Start in report-only mode so you can see what would break before enforcing:\n\n' +
          "  Content-Security-Policy-Report-Only: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'\n\n" +
          'Collect violation reports, tighten until the report is clean, then switch the header name to ' +
          'Content-Security-Policy to enforce it. Avoid \'unsafe-inline\' for scripts; use nonces or hashes instead.',
        references: [REF.owaspCsp, REF.mdnCsp, REF.mozillaWebSecurity],
        confidence: 'high',
      }),
    );
    return;
  }

  if (!csp && reportOnly) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: 'Content-Security-Policy is report-only and not enforced',
        severity: 'low',
        impact:
          'A report-only policy tells you about violations but never blocks anything. The site currently ' +
          'gets the monitoring benefit of CSP with none of the protection.',
        remediation:
          'Once the violation reports are clean, rename the header from Content-Security-Policy-Report-Only ' +
          'to Content-Security-Policy so the browser starts enforcing it. You can keep both headers during ' +
          'the transition to test a stricter policy while enforcing a looser one.',
        evidence: `Content-Security-Policy-Report-Only: ${reportOnly}`,
        references: [REF.owaspCsp, REF.mdnCsp],
        confidence: 'high',
      }),
    );
    return;
  }

  const directives = parseDirectives(csp);
  const defaultSrc = directives.get('default-src');
  const scriptSrc = directives.get('script-src') || defaultSrc;

  if (scriptSrc?.some((source) => source.toLowerCase() === "'unsafe-inline'")) {
    const hasNonceOrHash = scriptSrc.some((source) => /^'(nonce-|sha(256|384|512)-)/i.test(source));
    const hasStrictDynamic = scriptSrc.some((s) => s.toLowerCase() === "'strict-dynamic'");
    findings.push(
      createFinding({
        check: 'security-headers',
        title: "Content-Security-Policy allows 'unsafe-inline' for scripts",
        severity: hasNonceOrHash && hasStrictDynamic ? 'low' : 'medium',
        impact:
          "'unsafe-inline' permits any inline <script> block or event-handler attribute to execute. That is " +
          'exactly the capability a cross-site scripting payload needs, so the policy stops defending against ' +
          'the attack it exists to prevent.' +
          (hasNonceOrHash
            ? " Modern browsers ignore 'unsafe-inline' when a nonce or hash is present, so this mainly affects older browsers."
            : ''),
        remediation:
          "Remove 'unsafe-inline' from script-src. Give each legitimate inline script a per-response nonce " +
          '(script-src \'nonce-<random>\') or its base64 SHA hash. For applications that load scripts dynamically, ' +
          "'strict-dynamic' with a nonce is usually the least disruptive path.",
        evidence: `script-src ${scriptSrc.join(' ')}`,
        references: [REF.owaspCsp, REF.mdnCsp],
        confidence: hasNonceOrHash ? 'medium' : 'high',
      }),
    );
  }

  if (scriptSrc?.some((source) => source.toLowerCase() === "'unsafe-eval'")) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: "Content-Security-Policy allows 'unsafe-eval'",
        severity: 'low',
        impact:
          "'unsafe-eval' re-enables eval(), new Function(), and string-argument setTimeout. These turn " +
          'attacker-controlled strings into executable code, widening what an injection flaw can reach.',
        remediation:
          "Remove 'unsafe-eval' and replace runtime code generation. Common sources are older template " +
          'engines and bundler dev-mode settings; both usually have a CSP-compatible production build option.',
        evidence: `script-src ${scriptSrc.join(' ')}`,
        references: [REF.owaspCsp, REF.mdnCsp],
        confidence: 'high',
      }),
    );
  }

  const wildcardIn = (values) => values?.some((source) => source === '*' || source === 'http:' || source === 'https:');
  if (wildcardIn(scriptSrc)) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: 'Content-Security-Policy permits scripts from any origin',
        severity: 'medium',
        impact:
          'A wildcard script source lets the page load JavaScript from any host on the internet. An attacker ' +
          'who can influence a script URL — through an open redirect, a stored value, or a compromised ' +
          'third party — can point it at code they control.',
        remediation:
          'Replace the wildcard with the explicit list of origins your scripts actually come from, or with ' +
          "'self' plus named CDN hostnames.",
        evidence: `script-src ${scriptSrc.join(' ')}`,
        references: [REF.owaspCsp, REF.mdnCsp],
        confidence: 'high',
      }),
    );
  }

  if (!defaultSrc) {
    const missing = CSP_FALLBACK_SENSITIVE.filter((directive) => !directives.has(directive));
    if (missing.length) {
      findings.push(
        createFinding({
          check: 'security-headers',
          title: 'Content-Security-Policy has no default-src fallback',
          severity: 'low',
          impact:
            'Without default-src, any resource type you did not name explicitly is completely unrestricted. ' +
            `This policy does not set ${missing.join(', ')}, so those resource types load from anywhere.`,
          remediation:
            "Add default-src 'self' as a baseline, then loosen individual directives only where a resource " +
            'type genuinely needs a different origin.',
          evidence: `Content-Security-Policy: ${csp}`,
          references: [REF.owaspCsp, REF.mdnCsp],
          confidence: 'medium',
        }),
      );
    }
  }

  if (!directives.has('object-src') && !defaultSrc) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: "Content-Security-Policy does not restrict plugin content (object-src)",
        severity: 'low',
        impact:
          '<object> and <embed> elements can host active content that bypasses script restrictions in ' +
          'some browsers.',
        remediation: "Add object-src 'none' unless the site genuinely embeds plugin content.",
        evidence: `Content-Security-Policy: ${csp}`,
        references: [REF.owaspCsp],
        confidence: 'medium',
      }),
    );
  }

  if (!directives.has('base-uri')) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: 'Content-Security-Policy does not restrict base-uri',
        severity: 'low',
        impact:
          'base-uri is not covered by default-src. If an attacker can inject a <base> tag, they can rewrite ' +
          'every relative URL on the page — including script sources — to point at their own server.',
        remediation: "Add base-uri 'self' (or base-uri 'none' if the page never uses a <base> tag).",
        evidence: `Content-Security-Policy: ${csp}`,
        references: [REF.owaspCsp, REF.mdnCsp],
        confidence: 'medium',
      }),
    );
  }
}

function checkHsts(headers, findings, { isHttps }) {
  if (!isHttps) return;

  const hsts = headerValue(headers, 'strict-transport-security');
  if (!hsts) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: 'Missing Strict-Transport-Security (HSTS) header',
        severity: 'medium',
        impact:
          'Without HSTS, a browser that has not yet been to your site over HTTPS will happily try plain HTTP ' +
          'first. Someone positioned on the network — public Wi-Fi, a hostile ISP, a compromised router — can ' +
          'intercept that first request and keep the whole session on HTTP, reading and modifying everything. ' +
          'HSTS tells the browser to refuse plain HTTP for your domain outright.',
        remediation:
          'Send this header over HTTPS:\n\n' +
          '  Strict-Transport-Security: max-age=31536000; includeSubDomains\n\n' +
          'Start with a short max-age (for example 300) to confirm nothing breaks, then raise it to a year. ' +
          'Add "preload" and submit the domain at hstspreload.org once you are confident every subdomain ' +
          'supports HTTPS — preloading is difficult to undo quickly.',
        references: [REF.mdnHsts, REF.owaspSecureHeaders, REF.hstsPreload, REF.mozillaWebSecurity],
        confidence: 'high',
      }),
    );
    return;
  }

  const directives = new Map(
    hsts
      .split(';')
      .map((part) => part.trim().toLowerCase())
      .filter(Boolean)
      .map((part) => {
        const idx = part.indexOf('=');
        return idx === -1 ? [part, true] : [part.slice(0, idx), part.slice(idx + 1)];
      }),
  );

  const maxAge = Number.parseInt(directives.get('max-age'), 10);

  if (Number.isNaN(maxAge)) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: 'Strict-Transport-Security header has no valid max-age',
        severity: 'medium',
        impact:
          'A HSTS header without a parsable max-age is ignored entirely by browsers, so the site gets no ' +
          'protection despite appearing to be configured.',
        remediation: 'Set an explicit max-age in seconds, e.g. Strict-Transport-Security: max-age=31536000; includeSubDomains',
        evidence: `Strict-Transport-Security: ${hsts}`,
        references: [REF.mdnHsts],
        confidence: 'high',
      }),
    );
    return;
  }

  if (maxAge === 0) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: 'Strict-Transport-Security is disabled (max-age=0)',
        severity: 'medium',
        impact:
          'max-age=0 actively instructs browsers to forget any HSTS policy they previously stored for this ' +
          'domain, returning users to the unprotected state.',
        remediation:
          'Unless you are deliberately rolling HSTS back, set a real lifetime: max-age=31536000; includeSubDomains',
        evidence: `Strict-Transport-Security: ${hsts}`,
        references: [REF.mdnHsts],
        confidence: 'high',
      }),
    );
    return;
  }

  const SIX_MONTHS = 15_552_000;
  if (maxAge < SIX_MONTHS) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: `Strict-Transport-Security max-age is short (${maxAge} seconds)`,
        severity: 'low',
        impact:
          'The protection expires once the max-age elapses without a revisit. Short lifetimes leave returning ' +
          'users unprotected and make the domain ineligible for the browser preload list, which requires at ' +
          'least one year.',
        remediation: 'Raise max-age to at least 31536000 (one year) once you are confident in your HTTPS setup.',
        evidence: `Strict-Transport-Security: ${hsts}`,
        references: [REF.mdnHsts, REF.hstsPreload],
        confidence: 'high',
      }),
    );
  }

  if (!directives.has('includesubdomains')) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: 'Strict-Transport-Security does not cover subdomains',
        severity: 'low',
        impact:
          'Without includeSubDomains the policy protects only this exact hostname. An attacker who can ' +
          'intercept traffic to any subdomain can serve HTTP content there and set or read cookies scoped ' +
          'to the parent domain.',
        remediation:
          'Add includeSubDomains once every subdomain (including internal ones) serves HTTPS correctly.',
        evidence: `Strict-Transport-Security: ${hsts}`,
        references: [REF.mdnHsts],
        confidence: 'medium',
      }),
    );
  }
}

function checkFraming(headers, findings) {
  const xfo = headerValue(headers, 'x-frame-options');
  const csp = headerValue(headers, 'content-security-policy');
  const frameAncestors = parseDirectives(csp).get('frame-ancestors');

  if (frameAncestors) {
    const permissive = frameAncestors.some((source) => source === '*');
    if (permissive) {
      findings.push(
        createFinding({
          check: 'security-headers',
          title: 'CSP frame-ancestors allows framing by any site',
          severity: 'medium',
          impact:
            'Any website can embed this page in an invisible iframe and trick users into clicking controls ' +
            'they cannot see — a clickjacking attack.',
          remediation:
            "Set frame-ancestors 'none' if the page should never be framed, or list the specific origins " +
            'that are allowed to embed it.',
          evidence: `frame-ancestors ${frameAncestors.join(' ')}`,
          references: [REF.owaspClickjacking, REF.mdnCsp],
          confidence: 'high',
        }),
      );
    }
    return;
  }

  if (!xfo) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: 'No clickjacking protection (missing frame-ancestors and X-Frame-Options)',
        severity: 'medium',
        impact:
          'Another site can load this page inside a transparent iframe, overlay its own content, and capture ' +
          'clicks the user believes they are making somewhere else. On pages with state-changing controls — ' +
          '"delete account", "authorize payment", "grant access" — this turns a visit to an unrelated site ' +
          'into an action on yours.',
        remediation:
          "Add a CSP frame-ancestors directive, which is the modern control:\n\n" +
          "  Content-Security-Policy: frame-ancestors 'none'\n\n" +
          'Use \'self\' instead if your own pages frame each other, or list allowed origins. Keep ' +
          'X-Frame-Options: DENY alongside it for older browsers.',
        references: [REF.owaspClickjacking, REF.mdnXfo, REF.mozillaWebSecurity],
        confidence: 'high',
      }),
    );
    return;
  }

  const value = xfo.trim().toUpperCase();
  if (value.startsWith('ALLOW-FROM')) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: 'X-Frame-Options uses the obsolete ALLOW-FROM directive',
        severity: 'low',
        impact:
          'No current browser supports ALLOW-FROM. Browsers that do not understand the value ignore the ' +
          'header entirely, so the page is effectively unprotected against framing.',
        remediation:
          'Replace it with a CSP directive, which browsers do support:\n\n' +
          '  Content-Security-Policy: frame-ancestors https://allowed-partner.example',
        evidence: `X-Frame-Options: ${xfo}`,
        references: [REF.owaspClickjacking, REF.mdnXfo],
        confidence: 'high',
      }),
    );
  } else if (!['DENY', 'SAMEORIGIN'].includes(value)) {
    findings.push(
      createFinding({
        check: 'security-headers',
        title: `X-Frame-Options has an unrecognized value ("${xfo}")`,
        severity: 'low',
        impact: 'Browsers ignore values they do not recognize, leaving the page framable.',
        remediation: 'Use exactly DENY or SAMEORIGIN, and prefer a CSP frame-ancestors directive.',
        evidence: `X-Frame-Options: ${xfo}`,
        references: [REF.mdnXfo],
        confidence: 'high',
      }),
    );
  }
}

/** Header presence checks that are individually small but add up. */
const SIMPLE_HEADERS = [
  {
    name: 'x-content-type-options',
    title: 'Missing X-Content-Type-Options header',
    severity: 'low',
    valid: (value) => value.trim().toLowerCase() === 'nosniff',
    impact:
      'Browsers may ignore the declared Content-Type and guess at a file\'s real type. A user-uploaded file ' +
      'served as text/plain can be re-interpreted as HTML or JavaScript and executed in your origin.',
    remediation: 'Send X-Content-Type-Options: nosniff on every response.',
    references: () => [REF.mdnXcto, REF.owaspSecureHeaders],
  },
  {
    name: 'referrer-policy',
    title: 'Missing Referrer-Policy header',
    severity: 'low',
    valid: () => true,
    impact:
      'Without an explicit policy the browser default applies, and on same-protocol navigations that can send ' +
      'your full URL — including path and query string — to third-party sites. Password-reset tokens, ' +
      'session identifiers, and internal object IDs routinely leak this way.',
    remediation:
      'Send Referrer-Policy: strict-origin-when-cross-origin (a good default), or no-referrer if you never ' +
      'need referrer information.',
    references: () => [REF.mdnReferrerPolicy, REF.mozillaWebSecurity],
  },
  {
    name: 'permissions-policy',
    title: 'Missing Permissions-Policy header',
    severity: 'info',
    valid: () => true,
    impact:
      'Permissions-Policy controls which powerful browser features — camera, microphone, geolocation, ' +
      'payment — the page and its embedded frames may use. Without it, an injected or compromised third-party ' +
      'frame can request capabilities your site never intended to expose.',
    remediation:
      'Disable what you do not use, for example:\n\n' +
      '  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()',
    references: () => [REF.mdnPermissionsPolicy, REF.owaspSecureHeaders],
  },
  {
    name: 'cross-origin-opener-policy',
    title: 'Missing Cross-Origin-Opener-Policy header',
    severity: 'info',
    valid: () => true,
    impact:
      'COOP isolates your page from windows it opens or that open it, preventing cross-origin pages from ' +
      'holding a reference to your window object. It also closes off the browser side-channel attacks in the ' +
      'Spectre family.',
    remediation: 'Send Cross-Origin-Opener-Policy: same-origin unless you depend on cross-origin window messaging.',
    references: () => [REF.mdnCoop, REF.owaspSecureHeaders],
  },
];

function checkSimpleHeaders(headers, findings) {
  for (const spec of SIMPLE_HEADERS) {
    const value = headerValue(headers, spec.name);
    if (value === null) {
      findings.push(
        createFinding({
          check: 'security-headers',
          title: spec.title,
          severity: spec.severity,
          impact: spec.impact,
          remediation: spec.remediation,
          references: spec.references(),
          confidence: 'high',
        }),
      );
    } else if (!spec.valid(value)) {
      findings.push(
        createFinding({
          check: 'security-headers',
          title: `${spec.name} is set to an ineffective value`,
          severity: spec.severity,
          impact: spec.impact,
          remediation: spec.remediation,
          evidence: `${spec.name}: ${value}`,
          references: spec.references(),
          confidence: 'high',
        }),
      );
    }
  }
}

function checkDeprecatedXss(headers, findings) {
  const value = headerValue(headers, 'x-xss-protection');
  if (value === null) return;

  const normalized = value.trim().toLowerCase();
  if (normalized.startsWith('0')) return; // Explicitly disabled: the correct modern setting.

  findings.push(
    createFinding({
      check: 'security-headers',
      title: 'Deprecated X-Xss-Protection header is enabled',
      severity: 'low',
      impact:
        'The legacy XSS auditor this header controls has been removed from every major browser. Where it does ' +
        'still run, its filtering has itself been shown to introduce vulnerabilities by selectively disabling ' +
        'parts of a page. Enabling it provides no protection and can make things worse.',
      remediation:
        'Set X-Xss-Protection: 0 (or remove the header) and rely on Content-Security-Policy for XSS defense.',
      evidence: `X-Xss-Protection: ${value}`,
      references: [REF.owaspSecureHeaders, REF.mozillaWebSecurity],
      confidence: 'high',
    }),
  );
}

export default {
  id: 'security-headers',
  title: 'Security headers',
  description: 'Checks the response headers browsers rely on to constrain what a page may do.',

  async run(ctx) {
    const response = ctx.baseline;
    if (!response) return [];

    const findings = [];
    const headers = response.headers;
    const isHttps = new URL(response.finalUrl || response.url).protocol === 'https:';

    checkCsp(headers, findings);
    checkHsts(headers, findings, { isHttps });
    checkFraming(headers, findings);
    checkSimpleHeaders(headers, findings);
    checkDeprecatedXss(headers, findings);

    return findings;
  },
};
