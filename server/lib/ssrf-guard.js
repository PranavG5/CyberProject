/**
 * Network address safety guard.
 *
 * A scanner that fetches arbitrary user-supplied URLs is, by construction, a
 * server-side request forgery primitive. Without this module an operator could
 * be tricked into pointing the scanner at `http://169.254.169.254/` and reading
 * their own cloud credentials back out of the findings report.
 *
 * The defense has two halves:
 *
 *   1. Reject hostnames and literal addresses that resolve into reserved space.
 *   2. Validate the address the socket is *actually* about to connect to, via a
 *      custom DNS lookup hook (see http-client.js). Checking the hostname alone
 *      is not enough: DNS rebinding lets a name pass validation and then resolve
 *      to 127.0.0.1 microseconds later when the connection is made.
 */

import dns from 'node:dns/promises';
import net from 'node:net';

/** IPv4 ranges that must never be reachable from a scan. */
const BLOCKED_IPV4 = [
  ['0.0.0.0', 8, 'unspecified / "this network"'],
  ['10.0.0.0', 8, 'RFC1918 private network'],
  ['100.64.0.0', 10, 'RFC6598 carrier-grade NAT'],
  ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link-local (includes cloud instance metadata)'],
  ['172.16.0.0', 12, 'RFC1918 private network'],
  ['192.0.0.0', 24, 'IETF protocol assignments'],
  ['192.0.2.0', 24, 'TEST-NET-1 documentation range'],
  ['192.88.99.0', 24, '6to4 relay anycast'],
  ['192.168.0.0', 16, 'RFC1918 private network'],
  ['198.18.0.0', 15, 'benchmarking range'],
  ['198.51.100.0', 24, 'TEST-NET-2 documentation range'],
  ['203.0.113.0', 24, 'TEST-NET-3 documentation range'],
  ['224.0.0.0', 4, 'multicast'],
  ['240.0.0.0', 4, 'reserved'],
];

/** IPv6 ranges that must never be reachable from a scan. */
const BLOCKED_IPV6 = [
  ['::', 128, 'unspecified address'],
  ['::1', 128, 'loopback'],
  ['::', 96, 'deprecated IPv4-compatible IPv6 address (RFC4291)'],
  ['64:ff9b::', 96, 'NAT64 translation prefix'],
  ['100::', 64, 'discard-only prefix'],
  ['2001:db8::', 32, 'documentation range'],
  ['fc00::', 7, 'unique local address'],
  ['fe80::', 10, 'link-local'],
  ['ff00::', 8, 'multicast'],
];

/**
 * Hostnames that resolve to metadata or internal services on major clouds and
 * container platforms. Blocked by name as well as by address, because some of
 * these are served over addresses that look publicly routable.
 */
const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  'instance-data.ec2.internal',
  'kubernetes.default',
  'kubernetes.default.svc',
  'host.docker.internal',
  'gateway.docker.internal',
]);

const BLOCKED_HOST_SUFFIXES = ['.localhost', '.local', '.internal', '.localdomain'];

export class BlockedTargetError extends Error {
  constructor(message, { host, address, reason } = {}) {
    super(message);
    this.name = 'BlockedTargetError';
    this.host = host;
    this.address = address;
    this.reason = reason;
  }
}

/** Convert dotted-quad IPv4 to an unsigned 32-bit integer. */
function ipv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    value = (value << 8) | octet;
  }
  return value >>> 0;
}

/** Expand any valid IPv6 form into its 16 raw bytes. */
function ipv6ToBytes(ip) {
  let address = ip;

  // Normalize the IPv4-in-IPv6 textual form (e.g. ::ffff:192.168.1.1) by
  // rewriting the dotted quad as the two hex groups it actually occupies. That
  // keeps the rest of this function a single uniform 8-group parse.
  const lastColon = address.lastIndexOf(':');
  if (lastColon !== -1 && address.slice(lastColon + 1).includes('.')) {
    const v4 = ipv4ToInt(address.slice(lastColon + 1));
    if (v4 === null) return null;
    const high = ((v4 >>> 16) & 0xffff).toString(16);
    const low = (v4 & 0xffff).toString(16);
    address = `${address.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const halves = address.split('::');
  if (halves.length > 2) return null;

  const parseGroups = (segment) =>
    segment === '' ? [] : segment.split(':').map((group) => Number.parseInt(group, 16));

  const head = parseGroups(halves[0]);
  const tailGroups = halves.length === 2 ? parseGroups(halves[1]) : [];
  if ([...head, ...tailGroups].some((group) => Number.isNaN(group) || group < 0 || group > 0xffff)) {
    return null;
  }

  let groups;
  if (halves.length === 2) {
    const fillLength = 8 - head.length - tailGroups.length;
    if (fillLength < 1) return null;
    groups = [...head, ...new Array(fillLength).fill(0), ...tailGroups];
  } else {
    groups = head;
  }
  if (groups.length !== 8) return null;

  const bytes = [];
  for (const group of groups) {
    bytes.push((group >> 8) & 0xff, group & 0xff);
  }
  return bytes;
}

function ipv4InCidr(ipInt, baseIp, prefix) {
  const baseInt = ipv4ToInt(baseIp);
  if (baseInt === null) return false;
  if (prefix === 0) return true;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

function ipv6InCidr(bytes, baseIp, prefix) {
  const baseBytes = ipv6ToBytes(baseIp);
  if (!baseBytes) return false;
  const fullBytes = Math.floor(prefix / 8);
  const remainderBits = prefix % 8;
  for (let i = 0; i < fullBytes; i += 1) {
    if (bytes[i] !== baseBytes[i]) return false;
  }
  if (remainderBits === 0) return true;
  const mask = (0xff << (8 - remainderBits)) & 0xff;
  return (bytes[fullBytes] & mask) === (baseBytes[fullBytes] & mask);
}

/**
 * Classify a literal IP address.
 * @returns {{ safe: boolean, reason?: string, family?: 4 | 6 }}
 */
export function classifyAddress(address) {
  const family = net.isIP(address);

  if (family === 4) {
    const ipInt = ipv4ToInt(address);
    if (ipInt === null) return { safe: false, reason: 'malformed IPv4 address' };
    if (ipInt === 0xffffffff) return { safe: false, reason: 'broadcast address', family: 4 };
    for (const [base, prefix, reason] of BLOCKED_IPV4) {
      if (ipv4InCidr(ipInt, base, prefix)) return { safe: false, reason, family: 4 };
    }
    return { safe: true, family: 4 };
  }

  if (family === 6) {
    const bytes = ipv6ToBytes(address);
    if (!bytes) return { safe: false, reason: 'malformed IPv6 address' };

    // IPv4-mapped (::ffff:0:0/96) and 6to4 (2002::/16) tunnel an IPv4 address
    // inside an IPv6 one. Unwrap and judge the inner address on its own merits,
    // otherwise ::ffff:127.0.0.1 would sail straight past the IPv4 rules.
    const isV4Mapped = bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
    if (isV4Mapped) {
      const inner = bytes.slice(12).join('.');
      const result = classifyAddress(inner);
      return { ...result, family: 6, reason: result.reason && `IPv4-mapped: ${result.reason}` };
    }
    if (bytes[0] === 0x20 && bytes[1] === 0x02) {
      const inner = bytes.slice(2, 6).join('.');
      const result = classifyAddress(inner);
      if (!result.safe) return { safe: false, family: 6, reason: `6to4-embedded: ${result.reason}` };
    }

    for (const [base, prefix, reason] of BLOCKED_IPV6) {
      if (ipv6InCidr(bytes, base, prefix)) return { safe: false, reason, family: 6 };
    }
    return { safe: true, family: 6 };
  }

  return { safe: false, reason: 'not an IP address' };
}

/** Reject hostnames that are internal by convention before we even resolve them. */
export function classifyHostname(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  if (!host) return { safe: false, reason: 'empty hostname' };
  if (BLOCKED_HOSTNAMES.has(host)) return { safe: false, reason: 'internal service hostname' };
  for (const suffix of BLOCKED_HOST_SUFFIXES) {
    if (host.endsWith(suffix)) {
      return { safe: false, reason: `reserved "${suffix}" domain suffix` };
    }
  }
  return { safe: true };
}

/**
 * Resolve a hostname and confirm every address it maps to is publicly routable.
 * All addresses are checked, not just the first: a name that returns both a
 * public and a loopback address is still a rebinding risk.
 *
 * @returns {Promise<string[]>} the vetted addresses
 */
export async function resolveAndVerify(hostname, { allowPrivate = false } = {}) {
  const literal = net.isIP(hostname);
  if (literal) {
    const verdict = classifyAddress(hostname);
    if (!verdict.safe && !allowPrivate) {
      throw new BlockedTargetError(
        `Refusing to scan ${hostname}: ${verdict.reason}.`,
        { host: hostname, address: hostname, reason: verdict.reason },
      );
    }
    return [hostname];
  }

  const nameVerdict = classifyHostname(hostname);
  if (!nameVerdict.safe && !allowPrivate) {
    throw new BlockedTargetError(
      `Refusing to scan ${hostname}: ${nameVerdict.reason}.`,
      { host: hostname, reason: nameVerdict.reason },
    );
  }

  let records;
  try {
    records = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch (error) {
    throw new BlockedTargetError(
      `Could not resolve ${hostname} (${error.code || error.message}). Check the domain name.`,
      { host: hostname, reason: 'dns-resolution-failed' },
    );
  }

  if (!records.length) {
    throw new BlockedTargetError(`${hostname} did not resolve to any address.`, {
      host: hostname,
      reason: 'no-dns-records',
    });
  }

  if (!allowPrivate) {
    for (const record of records) {
      const verdict = classifyAddress(record.address);
      if (!verdict.safe) {
        throw new BlockedTargetError(
          `Refusing to scan ${hostname}: it resolves to ${record.address} (${verdict.reason}). ` +
            'Set ALLOW_PRIVATE_TARGETS=true only on an isolated lab network you control.',
          { host: hostname, address: record.address, reason: verdict.reason },
        );
      }
    }
  }

  return records.map((record) => record.address);
}

export const _internals = { ipv4ToInt, ipv6ToBytes, BLOCKED_IPV4, BLOCKED_IPV6 };
