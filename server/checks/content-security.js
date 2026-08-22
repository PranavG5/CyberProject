/**
 * Page content security checks.
 *
 * Parses the HTML already retrieved by the baseline request and looks for
 * patterns that weaken the page regardless of how well the server is
 * configured: content loaded over plain HTTP, third-party scripts with no
 * integrity guarantee, and forms that submit credentials insecurely.
 */

import net from 'node:net';

import { createFinding, REF } from '../lib/findings.js';
import { extractAttributes, isHtml } from '../lib/parse.js';
import { classifyAddress, classifyHostname } from '../lib/ssrf-guard.js';

/** True when the page lives on a local or private host. */
function isLocalPage(pageUrl) {
  const hostname = new URL(pageUrl).hostname.replace(/^\[|\]$/g, '');
  return net.isIP(hostname)
    ? !classifyAddress(hostname).safe
    : !classifyHostname(hostname).safe;
}

/** Resource-loading attributes worth resolving, by tag. */
const RESOURCE_TAGS = [
  ['script', 'src'],
  ['link', 'href'],
  ['img', 'src'],
  ['iframe', 'src'],
  ['source', 'src'],
  ['video', 'src'],
  ['audio', 'src'],
  ['embed', 'src'],
  ['object', 'data'],
];

function checkMixedContent(html, pageUrl, findings) {
  if (new URL(pageUrl).protocol !== 'https:') return;

  const active = new Set();
  const passive = new Set();

  for (const [tag, attribute] of RESOURCE_TAGS) {
    for (const { value } of extractAttributes(html, tag, attribute)) {
      if (!/^http:\/\//i.test(value)) continue;
      // Scripts, stylesheets, and frames can change the page; media cannot.
      if (['script', 'link', 'iframe', 'object', 'embed'].includes(tag)) active.add(value);
      else passive.add(value);
    }
  }

  if (active.size) {
    findings.push(
      createFinding({
        check: 'content-security',
        title: 'Active mixed content loaded over plain HTTP',
        severity: 'high',
        impact:
          'This HTTPS page pulls scripts, stylesheets, or frames over unencrypted HTTP. Anyone on the network ' +
          'path can rewrite those responses in transit and inject code that runs with the full privileges of ' +
          'your origin, which nullifies the protection HTTPS was there to provide. Modern browsers block most ' +
          'of these requests outright, so the affected features are probably broken as well.',
        remediation:
          'Change the URLs to https://. If a third party genuinely has no HTTPS endpoint, host the asset ' +
          'yourself or drop it. Adding "Content-Security-Policy: upgrade-insecure-requests" is a useful ' +
          'stopgap while you find every reference.',
        evidence: [...active].slice(0, 10).join('\n'),
        references: [REF.mdnMixedContent, REF.mozillaWebSecurity],
        confidence: 'high',
      }),
    );
  }

  if (passive.size) {
    findings.push(
      createFinding({
        check: 'content-security',
        title: 'Passive mixed content loaded over plain HTTP',
        severity: 'low',
        impact:
          'Images or media on this HTTPS page load over HTTP. An attacker on the network can swap them for ' +
          'different content and can see which resources the user is fetching. Browsers also downgrade the ' +
          'padlock indicator, which undermines user trust.',
        remediation: 'Serve these assets over HTTPS, or use protocol-relative paths on a fully HTTPS origin.',
        evidence: [...passive].slice(0, 10).join('\n'),
        references: [REF.mdnMixedContent],
        confidence: 'high',
      }),
    );
  }
}

function checkSubresourceIntegrity(html, pageUrl, findings) {
  const pageHost = new URL(pageUrl).host;
  const missing = [];

  for (const tag of ['script', 'link']) {
    const attribute = tag === 'script' ? 'src' : 'href';
    for (const entry of extractAttributes(html, tag, attribute)) {
      if (!/^https?:\/\//i.test(entry.value)) continue;
      let host;
      try {
        host = new URL(entry.value).host;
      } catch {
        continue;
      }
      if (host === pageHost) continue;
      if (tag === 'link' && !/\brel\s*=\s*["']?stylesheet/i.test(entry.tag)) continue;
      if (/\bintegrity\s*=/i.test(entry.tag)) continue;
      missing.push(entry.value);
    }
  }

  if (!missing.length) return;

  findings.push(
    createFinding({
      check: 'content-security',
      title: `${missing.length} third-party resource(s) loaded without Subresource Integrity`,
      severity: 'low',
      impact:
        'Scripts and stylesheets from other domains execute with the same privileges as your own code. ' +
        'Without an integrity hash, you are trusting that the third party is never compromised and never ' +
        'changes the file. Supply-chain attacks on CDN-hosted libraries work exactly this way: the URL stays ' +
        'the same and the contents change.',
      remediation:
        'Add an integrity hash and crossorigin attribute to each external script and stylesheet:\n\n' +
        '  <script src="https://cdn.example/lib.js"\n' +
        '          integrity="sha384-<base64-hash>"\n' +
        '          crossorigin="anonymous"></script>\n\n' +
        'Generate the hash with: openssl dgst -sha384 -binary lib.js | openssl base64 -A\n' +
        'Note that SRI requires a pinned version; it cannot be used with URLs that always serve "latest".',
      evidence: missing.slice(0, 10).join('\n'),
      references: [REF.mdnSri, REF.mozillaWebSecurity],
      confidence: 'medium',
    }),
  );
}

function checkForms(html, pageUrl, findings) {
  const pageIsHttps = new URL(pageUrl).protocol === 'https:';
  const insecureActions = [];

  for (const { value } of extractAttributes(html, 'form', 'action')) {
    if (/^http:\/\//i.test(value)) insecureActions.push(value);
  }

  if (insecureActions.length) {
    findings.push(
      createFinding({
        check: 'content-security',
        title: 'Form submits over unencrypted HTTP',
        severity: 'high',
        impact:
          'Everything typed into this form travels in clear text. Anyone between the user and the server — ' +
          'on the same Wi-Fi, at an ISP, on a compromised router — can read it and can alter the response. ' +
          'Browsers show an explicit "not secure" warning when such a form contains a password field.',
        remediation: 'Change the form action to an https:// URL and redirect the HTTP endpoint to HTTPS.',
        evidence: insecureActions.slice(0, 5).join('\n'),
        references: [REF.mozillaWebSecurity, REF.owaspTls],
        confidence: 'high',
      }),
    );
  }

  const hasPasswordField = /<input\b[^>]*\btype\s*=\s*["']?password["']?/i.test(html);
  if (hasPasswordField && !pageIsHttps) {
    const local = isLocalPage(pageUrl);
    findings.push(
      createFinding({
        check: 'content-security',
        title: local
          ? 'Login form is served over HTTP (fine locally, critical in production)'
          : 'Password field served over plain HTTP',
        severity: local ? 'low' : 'critical',
        impact:
          'A login form delivered over HTTP can be modified in transit before it ever reaches the user, so ' +
          'even an HTTPS form action does not save it: an attacker rewrites the action to their own server ' +
          'and harvests the credentials directly. The password is exposed regardless of how the submission is ' +
          'handled.',
        remediation:
          'Serve every page containing a password field over HTTPS, redirect all HTTP traffic to HTTPS, and ' +
          'enable HSTS so browsers stop attempting HTTP in the first place.',
        evidence:
          `Page ${pageUrl} contains an <input type="password"> and was served over HTTP.` +
          (local ? '\n\nThis is a local address, so it is only a warning about the deployed site.' : ''),
        references: [REF.owaspTls, REF.mozillaWebSecurity, REF.owaspTop10],
        confidence: 'high',
      }),
    );
  }

  // Autocomplete on a password field is a defensible product decision, so this
  // stays informational rather than being reported as a defect.
  const targetBlank = extractAttributes(html, 'a', 'target').filter(
    (entry) => entry.value === '_blank' && !/\brel\s*=\s*["'][^"']*noopener/i.test(entry.tag),
  );
  if (targetBlank.length) {
    findings.push(
      createFinding({
        check: 'content-security',
        title: `${targetBlank.length} link(s) using target="_blank" without rel="noopener"`,
        severity: 'info',
        impact:
          'A page opened with target="_blank" receives a window.opener reference and can navigate the ' +
          'original tab somewhere else — a phishing technique known as tabnabbing. Browsers released since ' +
          '2021 imply rel="noopener" automatically, so this mainly affects older clients.',
        remediation: 'Add rel="noopener noreferrer" to links that open in a new tab.',
        evidence: targetBlank.slice(0, 5).map((entry) => entry.tag.slice(0, 120)).join('\n'),
        references: [REF.owaspCheatSheets, REF.mozillaWebSecurity],
        confidence: 'medium',
      }),
    );
  }
}

export default {
  id: 'content-security',
  title: 'Page content',
  description: 'Analyses the returned HTML for mixed content, unverified third-party code, and unsafe forms.',

  async run(ctx) {
    const response = ctx.baseline;
    if (!response || !isHtml(response) || !response.body) return [];

    const findings = [];
    const pageUrl = response.finalUrl || response.url;
    const html = response.body;

    checkMixedContent(html, pageUrl, findings);
    checkSubresourceIntegrity(html, pageUrl, findings);
    checkForms(html, pageUrl, findings);
    return findings;
  },
};
