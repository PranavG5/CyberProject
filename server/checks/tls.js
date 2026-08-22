/**
 * TLS / HTTPS configuration checks.
 *
 * Certificate details come from the baseline connection at no extra cost. To
 * establish which protocol versions a server still accepts we open one
 * handshake per version and close it immediately — no data is exchanged, no
 * request is sent, and nothing is negotiated beyond what a browser does on
 * every visit.
 */

import tls from 'node:tls';

import { createFinding, REF } from '../lib/findings.js';
import { tryFetch } from '../lib/http-client.js';
import config from '../config.js';

/** Versions to probe, oldest first. */
const PROTOCOL_PROBES = [
  { version: 'TLSv1', label: 'TLS 1.0', deprecated: true },
  { version: 'TLSv1.1', label: 'TLS 1.1', deprecated: true },
  { version: 'TLSv1.2', label: 'TLS 1.2', deprecated: false },
  { version: 'TLSv1.3', label: 'TLS 1.3', deprecated: false },
];

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Attempt a handshake pinned to exactly one protocol version.
 * @returns {Promise<{supported: boolean, untestable?: boolean, error?: string}>}
 */
function probeProtocol(host, port, version, timeoutMs) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      try {
        socket?.destroy();
      } catch {
        /* already gone */
      }
      resolve(result);
    };

    let socket;
    try {
      socket = tls.connect({
        host,
        port,
        servername: /^[\d.]+$/.test(host) ? undefined : host,
        minVersion: version,
        maxVersion: version,
        rejectUnauthorized: false,
        // Legacy versions are unreachable under OpenSSL 3 defaults. Lowering the
        // security level lets us ask the question; the server still decides.
        ciphers: version === 'TLSv1' || version === 'TLSv1.1' ? 'ALL:@SECLEVEL=0' : undefined,
        timeout: timeoutMs,
      });
    } catch (error) {
      // Thrown synchronously when the local OpenSSL build cannot offer this
      // version at all, which says nothing about the server.
      return resolve({ supported: false, untestable: true, error: String(error.message) });
    }

    socket.once('secureConnect', () => {
      finish({ supported: true, protocol: socket.getProtocol(), cipher: socket.getCipher() });
    });
    socket.once('error', (error) => {
      const message = String(error.message || error);
      const localLimitation =
        /no protocols available|unsupported protocol|version too low|library has no ciphers/i.test(message);
      finish({ supported: false, untestable: localLimitation, error: message });
    });
    socket.once('timeout', () => finish({ supported: false, error: 'timeout' }));
  });
}

function checkCertificate(tlsInfo, hostname, findings) {
  const cert = tlsInfo?.certificate;
  if (!cert || !cert.valid_to) return;

  const now = Date.now();
  const notAfter = Date.parse(cert.valid_to);
  const notBefore = Date.parse(cert.valid_from);
  const subject = cert.subject?.CN || '(no common name)';
  const issuer = cert.issuer?.CN || cert.issuer?.O || '(unknown issuer)';
  const evidence =
    `Subject:  ${subject}\n` +
    `Issuer:   ${issuer}\n` +
    `Valid:    ${cert.valid_from} to ${cert.valid_to}\n` +
    (cert.subjectaltname ? `SAN:      ${cert.subjectaltname}\n` : '') +
    `Key:      ${cert.bits ? `${cert.bits}-bit ` : ''}${cert.asn1Curve || cert.nistCurve || cert.modulus ? '' : ''}`.trim();

  if (Number.isFinite(notAfter) && notAfter < now) {
    findings.push(
      createFinding({
        check: 'tls',
        title: 'TLS certificate has expired',
        severity: 'critical',
        impact:
          'Every visitor sees a full-page browser interstitial warning them the site may be impersonated, and ' +
          'most will leave. API clients and mobile apps fail outright. Worse, expired certificates train users ' +
          'to click through security warnings, which is exactly the habit a real attacker relies on.',
        remediation:
          'Renew the certificate now. Then automate it so this cannot recur — certbot with a systemd timer, ' +
          'or your platform\'s managed certificate feature — and add an expiry monitor that alerts at least ' +
          '14 days out.',
        evidence,
        references: [REF.owaspTls, REF.mozillaTls],
        confidence: 'high',
      }),
    );
  } else if (Number.isFinite(notAfter)) {
    const daysLeft = Math.floor((notAfter - now) / DAY_MS);
    if (daysLeft <= 14) {
      findings.push(
        createFinding({
          check: 'tls',
          title: `TLS certificate expires in ${daysLeft} day(s)`,
          severity: daysLeft <= 7 ? 'medium' : 'low',
          impact:
            'When this certificate lapses the site becomes unreachable for practical purposes: browsers show ' +
            'a blocking warning and non-browser clients refuse to connect.',
          remediation:
            'Renew now rather than at the deadline, and confirm the automatic renewal job is actually running ' +
            '(a renewal timer that has silently failed is the usual cause of a surprise expiry).',
          evidence,
          references: [REF.owaspTls, REF.mozillaTls],
          confidence: 'high',
        }),
      );
    }
  }

  if (Number.isFinite(notBefore) && notBefore > now) {
    findings.push(
      createFinding({
        check: 'tls',
        title: 'TLS certificate is not yet valid',
        severity: 'high',
        impact:
          'The certificate\'s validity period starts in the future, so clients reject it exactly as they would ' +
          'an expired one. This usually means the server clock is wrong or the wrong certificate was deployed.',
        remediation: 'Check the server clock (enable NTP) and confirm the intended certificate is installed.',
        evidence,
        references: [REF.owaspTls],
        confidence: 'high',
      }),
    );
  }

  if (!tlsInfo.authorized && tlsInfo.authorizationError) {
    const error = tlsInfo.authorizationError;
    const isHostnameIssue = /hostname|altname|ERR_TLS_CERT_ALTNAME_INVALID/i.test(error);
    const isSelfSigned = /self.signed/i.test(error);
    const alreadyReported = /CERT_HAS_EXPIRED|NOT_YET_VALID/i.test(error);

    if (!alreadyReported) {
      findings.push(
        createFinding({
          check: 'tls',
          title: isHostnameIssue
            ? 'TLS certificate does not match the hostname'
            : isSelfSigned
              ? 'TLS certificate is self-signed'
              : 'TLS certificate chain is not trusted',
          severity: 'high',
          impact: isHostnameIssue
            ? `The certificate presented is not valid for ${hostname}, so browsers block the connection with a ` +
              'warning. Users who click through are no longer protected against interception, because the ' +
              'check that would detect an impostor is the one they just overrode.'
            : isSelfSigned
              ? 'A self-signed certificate encrypts the connection but proves nothing about who is on the other ' +
                'end, so it cannot distinguish your server from an attacker intercepting the traffic. Browsers ' +
                'warn on every visit.'
              : 'The chain presented does not link back to a trusted root — usually a missing intermediate ' +
                'certificate. It often works in browsers that cache intermediates while failing in curl, ' +
                'mobile apps, and other clients, which makes it easy to miss.',
          remediation: isHostnameIssue
            ? `Reissue the certificate with ${hostname} in the Subject Alternative Name list, or serve this ` +
              'hostname from a virtual host that has the right certificate.'
            : isSelfSigned
              ? 'Replace it with a certificate from a public CA. Let\'s Encrypt issues them free and automates ' +
                'renewal. Self-signed certificates are only appropriate on internal systems with a private CA.'
              : 'Install the full chain, not just the leaf certificate. Most CAs publish a "fullchain" bundle ' +
                'for exactly this. Verify with: openssl s_client -connect ' + `${hostname}:443 -showcerts`,
          evidence: `${evidence}\nVerification error: ${error}`,
          references: [REF.owaspTls, REF.mozillaTls],
          confidence: 'high',
        }),
      );
    }
  }

  if (cert.bits && cert.bits < 2048 && !cert.asn1Curve && !cert.nistCurve) {
    findings.push(
      createFinding({
        check: 'tls',
        title: `TLS certificate uses a weak ${cert.bits}-bit RSA key`,
        severity: 'high',
        impact:
          'RSA keys below 2048 bits are considered breakable and are rejected by current browsers and CAs. ' +
          'An attacker who factors the key can decrypt captured traffic and impersonate the site.',
        remediation: 'Reissue with at least a 2048-bit RSA key, or a 256-bit ECDSA (P-256) key.',
        evidence,
        references: [REF.mozillaTls, REF.owaspTls],
        confidence: 'high',
      }),
    );
  }

  const sigAlg = cert.sigalg || '';
  if (/sha1|md5/i.test(sigAlg)) {
    findings.push(
      createFinding({
        check: 'tls',
        title: `TLS certificate signed with a broken algorithm (${sigAlg})`,
        severity: 'high',
        impact:
          'SHA-1 and MD5 signatures are vulnerable to practical collision attacks, meaning a forged ' +
          'certificate for this domain can be constructed. Browsers have rejected these since 2017.',
        remediation: 'Reissue the certificate with a SHA-256 or stronger signature.',
        evidence: `${evidence}\nSignature algorithm: ${sigAlg}`,
        references: [REF.mozillaTls, REF.owaspTls],
        confidence: 'high',
      }),
    );
  }
}

async function checkProtocolVersions(ctx, hostname, port, findings) {
  const results = [];
  for (const probe of PROTOCOL_PROBES) {
    if (ctx.budget.exhausted) break;
    ctx.budget.consume();
    const result = await ctx.queue.push(() =>
      probeProtocol(hostname, port, probe.version, Math.min(ctx.timeoutMs ?? config.scan.timeoutMs, 8000)),
    );
    results.push({ ...probe, ...result });
  }

  const deprecatedSupported = results.filter((r) => r.deprecated && r.supported);
  if (deprecatedSupported.length) {
    findings.push(
      createFinding({
        check: 'tls',
        title: `Server still accepts deprecated ${deprecatedSupported.map((r) => r.label).join(' and ')}`,
        severity: 'medium',
        impact:
          'TLS 1.0 and 1.1 were formally deprecated in 2021 (RFC 8996). They lack modern cipher suites and are ' +
          'exposed to downgrade attacks such as BEAST and POODLE. Continuing to accept them also breaks PCI DSS ' +
          'compliance for anything handling card data. Because every current browser already uses TLS 1.2 or ' +
          '1.3, keeping the old versions enabled almost never serves a real user — it only serves an attacker ' +
          'trying to force a downgrade.',
        remediation:
          'Require TLS 1.2 as a minimum.\n\n' +
          '  nginx:  ssl_protocols TLSv1.2 TLSv1.3;\n' +
          '  Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3\n\n' +
          'Mozilla\'s SSL Configuration Generator produces a complete config for your server and required ' +
          'client compatibility level.',
        evidence: results
          .map((r) => `${r.label}: ${r.untestable ? 'could not test locally' : r.supported ? 'accepted' : 'rejected'}`)
          .join('\n'),
        references: [REF.mozillaTls, REF.owaspTls],
        confidence: 'high',
      }),
    );
  }

  const tls13 = results.find((r) => r.version === 'TLSv1.3');
  if (tls13 && !tls13.supported && !tls13.untestable) {
    findings.push(
      createFinding({
        check: 'tls',
        title: 'TLS 1.3 is not supported',
        severity: 'info',
        impact:
          'TLS 1.3 removes the legacy cipher suites and handshake modes that most TLS attacks depend on, and ' +
          'connects faster. Not offering it is not a vulnerability, but it leaves security and performance ' +
          'improvements unused.',
        remediation:
          'Enable TLS 1.3 in your server configuration. It requires OpenSSL 1.1.1 or newer; on older ' +
          'distributions this may mean upgrading the TLS library or terminating TLS at a modern proxy or CDN.',
        evidence: results
          .map((r) => `${r.label}: ${r.untestable ? 'could not test locally' : r.supported ? 'accepted' : 'rejected'}`)
          .join('\n'),
        references: [REF.mozillaTls],
        confidence: 'medium',
      }),
    );
  }

  return results;
}

function checkNegotiatedCipher(tlsInfo, findings) {
  const cipher = tlsInfo?.cipher;
  if (!cipher?.name) return;

  const name = cipher.name.toUpperCase();
  const weak = [
    [/\bRC4\b/, 'RC4 has known biases that allow plaintext recovery'],
    [/\b3DES|DES-CBC3\b/, '3DES is vulnerable to the Sweet32 birthday attack'],
    [/\bDES-CBC\b/, 'single DES is trivially breakable'],
    [/\bNULL\b/, 'a NULL cipher provides no encryption at all'],
    [/\bEXPORT|EXP-/, 'export-grade ciphers use deliberately weakened key lengths'],
    [/\bMD5\b/, 'MD5 message authentication is broken'],
    [/\banon\b/i, 'anonymous key exchange provides no authentication'],
  ];

  for (const [pattern, reason] of weak) {
    if (pattern.test(name)) {
      findings.push(
        createFinding({
          check: 'tls',
          title: `Weak cipher suite negotiated (${cipher.name})`,
          severity: 'high',
          impact: `The connection negotiated ${cipher.name}, and ${reason}. Traffic protected by this suite ` +
            'should not be considered confidential against a capable attacker.',
          remediation:
            'Replace the cipher list with a modern one. Mozilla\'s SSL Configuration Generator produces a ' +
            'tested suite list for your server and target compatibility level.',
          evidence: `Negotiated: ${cipher.name} (${cipher.version || 'unknown version'})`,
          references: [REF.mozillaTls, REF.owaspTls],
          confidence: 'high',
        }),
      );
      return;
    }
  }
}

async function checkHttpRedirect(ctx, findings) {
  const target = ctx.target;
  if (!target.isHttps) {
    // Plain HTTP on a local dev server is the normal way to work, not a
    // defect. Worth a note so the production deployment gets checked, but
    // reporting it as High here would just train people to ignore the tool.
    const local = target.isLocal;
    findings.push(
      createFinding({
        check: 'tls',
        title: local
          ? 'Local server runs over plain HTTP (expected in development)'
          : 'Site was scanned over plain HTTP',
        severity: local ? 'info' : 'high',
        impact: local
          ? 'This is a local address, so unencrypted HTTP is normal for development and nothing is exposed ' +
            'to the network. It does mean this scan could not check anything TLS-related, so run the scan ' +
            'again against your staging or production URL to cover certificates, HSTS, and redirects.'
          : 'All traffic to this site travels unencrypted. Anyone on the network path can read every page, ' +
            'every form submission, and every cookie, and can modify responses in transit to inject content.',
        remediation: local
          ? 'No action needed locally. Before shipping, confirm the deployed site serves HTTPS, redirects ' +
            'HTTP to HTTPS with a 301, and sends an HSTS header.'
          : 'Obtain a certificate (Let\'s Encrypt is free and automatable), serve the site over HTTPS, ' +
            'redirect all HTTP requests to HTTPS with a 301, and then enable HSTS.',
        evidence: `Target URL: ${target.url.toString()}`,
        references: [REF.owaspTls, REF.mozillaWebSecurity],
        confidence: 'high',
      }),
    );
    return;
  }

  // The site answers on HTTPS; confirm the HTTP port redirects there.
  const httpUrl = new URL(target.url.toString());
  httpUrl.protocol = 'http:';
  httpUrl.port = '';

  const response = await tryFetch(httpUrl.toString(), ctx, { followRedirects: false, wantBody: false });
  if (!response) return; // No HTTP listener at all is a perfectly good outcome.

  const location = response.headers.location;
  const redirectsToHttps =
    response.status >= 300 && response.status < 400 && location && /^https:/i.test(new URL(location, httpUrl).protocol + '//');

  if (!redirectsToHttps) {
    const servesContent = response.status >= 200 && response.status < 300;
    findings.push(
      createFinding({
        check: 'tls',
        title: servesContent
          ? 'Site is served over plain HTTP as well as HTTPS'
          : 'HTTP does not redirect to HTTPS',
        severity: servesContent ? 'medium' : 'low',
        impact:
          'The HTTP port answers without sending visitors to the encrypted version. Anyone who types the ' +
          'domain, follows an old link, or is redirected by an attacker stays on an unencrypted connection ' +
          'where their session cookies and page content are exposed.',
        remediation:
          'Return a permanent redirect from every HTTP URL to its HTTPS equivalent:\n\n' +
          '  server {\n' +
          '    listen 80;\n' +
          '    server_name example.com;\n' +
          '    return 301 https://$host$request_uri;\n' +
          '  }\n\n' +
          'Then enable HSTS so browsers stop trying HTTP after the first visit.',
        evidence: `GET ${httpUrl} -> ${response.status}${location ? ` (Location: ${location})` : ' (no redirect)'}`,
        references: [REF.owaspTls, REF.mdnHsts, REF.mozillaWebSecurity],
        confidence: 'high',
      }),
    );
  }
}

/** Exported for tests: certificate logic must be verifiable without a live broken host. */
export const _internals = { checkCertificate, checkNegotiatedCipher, probeProtocol };

export default {
  id: 'tls',
  title: 'TLS / HTTPS configuration',
  description: 'Inspects the certificate, the protocol versions offered, and the HTTP-to-HTTPS transition.',

  async run(ctx) {
    const findings = [];
    const response = ctx.baseline;

    await checkHttpRedirect(ctx, findings);

    if (!ctx.target.isHttps || !response?.tls) return findings;

    checkCertificate(response.tls, ctx.target.hostname, findings);
    checkNegotiatedCipher(response.tls, findings);
    await checkProtocolVersions(ctx, ctx.target.hostname, ctx.target.port, findings);

    return findings;
  },
};
