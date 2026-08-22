/**
 * DNS-based email spoofing and certificate-issuance checks.
 *
 * Entirely passive: these are public DNS records, and reading them touches only
 * the resolver, never the target's servers. They are included because a domain
 * without SPF and DMARC can be spoofed in email by anyone, and phishing that
 * appears to come from your own domain is one of the most effective routes into
 * an organisation regardless of how well the website itself is configured.
 */

import dns from 'node:dns/promises';

import { createFinding, REF } from '../lib/findings.js';

/**
 * Look up records, distinguishing "the domain has none" from "we could not
 * find out". Collapsing those two into one answer produces exactly the kind of
 * confident false positive this tool must not emit: a resolver timeout would
 * otherwise be reported as "no SPF record published".
 *
 * @returns {Promise<{ resolved: boolean, records: any[], reason?: string }>}
 */
async function resolve(hostname, type, timeoutMs = 5000) {
  let timer;
  const lookup = (async () => {
    switch (type) {
      case 'TXT':
        return (await dns.resolveTxt(hostname)).map((chunks) => chunks.join(''));
      case 'MX':
        return await dns.resolveMx(hostname);
      case 'CAA':
        return await dns.resolveCaa(hostname);
      default:
        return [];
    }
  })();

  try {
    const records = await Promise.race([
      lookup,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(Object.assign(new Error('timeout'), { code: 'ETIMEOUT' })), timeoutMs);
      }),
    ]);
    return { resolved: true, records: records || [] };
  } catch (error) {
    // ENODATA and NOTFOUND are authoritative answers meaning "no such record".
    // Anything else (timeout, SERVFAIL, refused) means we simply do not know.
    if (error.code === 'ENODATA' || error.code === 'ENOTFOUND') {
      return { resolved: true, records: [] };
    }
    return { resolved: false, records: [], reason: error.code || String(error.message) };
  } finally {
    clearTimeout(timer);
  }
}

/** Reduce a hostname to its registrable domain, well enough for record lookups. */
function registrableDomain(hostname) {
  const labels = hostname.split('.').filter(Boolean);
  if (labels.length <= 2) return hostname;

  // Handle the common multi-part public suffixes without shipping a full PSL.
  const twoLevelSuffixes = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'sch.uk',
    'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
    'co.nz', 'net.nz', 'org.nz', 'govt.nz',
    'co.za', 'org.za', 'com.br', 'com.mx', 'com.ar', 'co.in', 'net.in', 'org.in',
    'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp',
    'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'com.sg', 'com.hk', 'com.tr', 'com.tw',
  ]);

  const lastTwo = labels.slice(-2).join('.');
  return twoLevelSuffixes.has(lastTwo) ? labels.slice(-3).join('.') : lastTwo;
}

function checkSpf(records, domain, hasMx, findings) {
  const spf = records?.filter((record) => /^v=spf1\b/i.test(record.trim())) ?? [];

  if (spf.length === 0) {
    findings.push(
      createFinding({
        check: 'dns-email',
        title: 'No SPF record published',
        severity: hasMx ? 'medium' : 'low',
        impact:
          `Without an SPF record, no receiving mail server can tell which hosts are allowed to send email as ` +
          `${domain}. Anyone can forge messages from your domain, and forged mail from a real company domain ` +
          'is markedly more effective at getting staff and customers to act on it.',
        remediation:
          'Publish a TXT record at the domain apex listing your legitimate senders, ending in a hard fail:\n\n' +
          '  v=spf1 include:_spf.google.com include:sendgrid.net -all\n\n' +
          'Start with ~all (soft fail) while you confirm nothing legitimate is missing, then tighten to -all.',
        evidence: `No "v=spf1" TXT record found for ${domain}`,
        references: [REF.spf],
        confidence: 'high',
      }),
    );
    return;
  }

  if (spf.length > 1) {
    findings.push(
      createFinding({
        check: 'dns-email',
        title: 'Multiple SPF records published',
        severity: 'medium',
        impact:
          'The specification requires exactly one SPF record. When a domain publishes several, receivers treat ' +
          'the result as a permanent error and typically ignore SPF altogether, so the protection is lost.',
        remediation: 'Merge them into a single TXT record combining every include: and ip4:/ip6: mechanism.',
        evidence: spf.join('\n'),
        references: [REF.spf],
        confidence: 'high',
      }),
    );
  }

  const record = spf[0];
  if (/[?+]all\b/i.test(record)) {
    findings.push(
      createFinding({
        check: 'dns-email',
        title: 'SPF record ends in a permissive "all" mechanism',
        severity: /\+all\b/i.test(record) ? 'high' : 'medium',
        impact:
          '"+all" tells receivers that every host on the internet is authorised to send mail as this domain, ' +
          'and "?all" declares no opinion at all. Either way the record provides no protection against ' +
          'spoofing while creating the appearance that SPF is configured.',
        remediation: 'Replace the trailing mechanism with -all (hard fail), or ~all while you verify your senders.',
        evidence: record,
        references: [REF.spf],
        confidence: 'high',
      }),
    );
  }
}

function checkDmarc(records, domain, hasMx, findings) {
  const dmarc = records?.find((record) => /^v=DMARC1\b/i.test(record.trim()));

  if (!dmarc) {
    findings.push(
      createFinding({
        check: 'dns-email',
        title: 'No DMARC record published',
        severity: hasMx ? 'medium' : 'low',
        impact:
          'DMARC is what tells receiving servers what to do when a message fails SPF or DKIM, and it is the ' +
          'only one of the three that covers the From address the recipient actually sees. Without it, SPF ' +
          'failures are advisory: most receivers still deliver the message.',
        remediation:
          'Publish a TXT record at _dmarc.' + domain + ' starting in monitoring mode:\n\n' +
          '  v=DMARC1; p=none; rua=mailto:dmarc-reports@' + domain + '\n\n' +
          'Review the aggregate reports for a few weeks to confirm your legitimate mail passes, then move to ' +
          'p=quarantine and finally p=reject.',
        evidence: `No TXT record found at _dmarc.${domain}`,
        references: [REF.dmarc],
        confidence: 'high',
      }),
    );
    return;
  }

  const policy = dmarc.match(/\bp\s*=\s*(none|quarantine|reject)\b/i)?.[1]?.toLowerCase();
  if (policy === 'none') {
    findings.push(
      createFinding({
        check: 'dns-email',
        title: 'DMARC policy is set to "none" (monitoring only)',
        severity: 'low',
        impact:
          'p=none asks receivers to report on failures but to deliver the message anyway. That is the right ' +
          'place to start, but on its own it does not stop anyone from spoofing the domain.',
        remediation:
          'Once the aggregate reports show your legitimate senders passing, move to p=quarantine and then ' +
          'p=reject. Use the pct= tag to roll the stricter policy out gradually if you send at volume.',
        evidence: dmarc,
        references: [REF.dmarc],
        confidence: 'high',
      }),
    );
  }
}

function checkCaa(records, domain, findings) {
  if (records && records.length > 0) return;

  findings.push(
    createFinding({
      check: 'dns-email',
      title: 'No CAA record published',
      severity: 'info',
      impact:
        'A CAA record names which certificate authorities may issue certificates for your domain. Without ' +
        'one, any of the hundreds of trusted CAs can issue a certificate for it, so a mis-issuance or a ' +
        'compromised CA anywhere in the ecosystem becomes your problem.',
      remediation:
        'Publish a CAA record naming only the CAs you use:\n\n' +
        '  ' + domain + '. IN CAA 0 issue "letsencrypt.org"\n' +
        '  ' + domain + '. IN CAA 0 iodef "mailto:security@' + domain + '"',
      evidence: `No CAA record found for ${domain}`,
      references: [REF.mozillaTls],
      confidence: 'high',
    }),
  );
}

export default {
  id: 'dns-email',
  title: 'DNS and email spoofing protection',
  description: 'Reads public DNS records covering email authentication and certificate issuance.',

  async run(ctx) {
    const hostname = ctx.target.hostname;
    if (/^[\d.]+$/.test(hostname) || hostname.includes(':')) return []; // IP literal.

    // A dev server has no email identity to spoof, and "localhost" has no
    // registrable domain. Reporting missing SPF here would be pure noise.
    if (ctx.target.isLocal) return [];

    const domain = registrableDomain(hostname);
    const findings = [];

    const [txt, dmarcTxt, mx, caa] = await Promise.all([
      resolve(domain, 'TXT'),
      resolve(`_dmarc.${domain}`, 'TXT'),
      resolve(domain, 'MX'),
      resolve(domain, 'CAA'),
    ]);

    const hasMx = mx.resolved && mx.records.length > 0;

    // Only judge a record set we actually managed to read.
    if (txt.resolved) checkSpf(txt.records, domain, hasMx, findings);
    if (dmarcTxt.resolved) checkDmarc(dmarcTxt.records, domain, hasMx, findings);
    if (caa.resolved) checkCaa(caa.records, domain, findings);

    const unresolved = [
      ['SPF (TXT)', txt],
      ['DMARC', dmarcTxt],
      ['MX', mx],
      ['CAA', caa],
    ].filter(([, result]) => !result.resolved);

    if (unresolved.length) {
      findings.push(
        createFinding({
          check: 'dns-email',
          title: 'Some DNS records could not be checked',
          severity: 'info',
          impact:
            'These lookups did not complete, so this scan cannot say whether the records exist. Treat the ' +
            'email-related results above as incomplete rather than clean.',
          remediation:
            'Re-run the scan, or check the records directly:\n\n' +
            unresolved
              .map(([label]) =>
                label === 'DMARC'
                  ? `  dig +short TXT _dmarc.${domain}`
                  : `  dig +short ${label.replace(/\s*\(.*\)/, '')} ${domain}`,
              )
              .join('\n'),
          evidence: unresolved.map(([label, result]) => `${label}: ${result.reason}`).join('\n'),
          references: [REF.spf, REF.dmarc],
          confidence: 'high',
        }),
      );
    }

    return findings;
  },
};
