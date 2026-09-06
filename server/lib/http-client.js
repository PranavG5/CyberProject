/**
 * Hardened HTTP client.
 *
 * Everything the scanner fetches goes through here. Beyond the ordinary work of
 * issuing a request, this module enforces the properties that keep the tool
 * non-intrusive and keep the operator safe:
 *
 *   - Every socket connects only to an address vetted by the SSRF guard. The
 *     vetting happens inside a custom DNS lookup hook, so the address checked is
 *     the exact address connected to. Validating the hostname up front and then
 *     letting Node resolve it again would leave a DNS-rebinding window open.
 *   - Redirects are followed manually so each hop is re-validated. An allowed
 *     public host redirecting to http://169.254.169.254/ is the whole reason.
 *   - Bodies are capped and the socket destroyed past the cap; we only ever need
 *     enough of a response to fingerprint it.
 *   - Requests are counted against a per-scan budget and spaced by the queue.
 */

import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns';
import net from 'node:net';
import zlib from 'node:zlib';
import { promisify } from 'node:util';

import { classifyAddress, BlockedTargetError } from './ssrf-guard.js';
import config from '../config.js';

const gunzip = promisify(zlib.gunzip);
const inflate = promisify(zlib.inflate);
const brotli = promisify(zlib.brotliDecompress);

/**
 * Build a DNS lookup function that refuses to hand the socket layer an address
 * in reserved space. Node calls this for every connection attempt, which is
 * precisely the hook we need: there is no gap between validation and connect.
 */
function createGuardedLookup(allowPrivate) {
  return function guardedLookup(hostname, options, callback) {
    const opts = typeof options === 'function' ? {} : options || {};
    const done = typeof options === 'function' ? options : callback;

    dns.lookup(
      hostname,
      { family: opts.family || 0, hints: opts.hints, all: true, verbatim: true },
      (error, records) => {
        if (error) return done(error);
        if (!records || records.length === 0) {
          return done(new BlockedTargetError(`${hostname} did not resolve to any address.`));
        }

        if (!allowPrivate) {
          // Fail closed if *any* answer is unsafe. A name that returns both a
          // public and a loopback address is the signature of a rebinding
          // attempt, not something to quietly filter down to the safe subset.
          for (const record of records) {
            const verdict = classifyAddress(record.address);
            if (!verdict.safe) {
              return done(
                new BlockedTargetError(
                  `Refusing to connect: ${hostname} resolves to ${record.address} (${verdict.reason}).`,
                  { host: hostname, address: record.address, reason: verdict.reason },
                ),
              );
            }
          }
        }

        if (opts.all) return done(null, records);
        return done(null, records[0].address, records[0].family);
      },
    );
  };
}

async function decompress(buffer, encoding) {
  if (!buffer.length) return buffer;
  try {
    switch ((encoding || '').toLowerCase()) {
      case 'gzip':
      case 'x-gzip':
        return await gunzip(buffer);
      case 'deflate':
        return await inflate(buffer);
      case 'br':
        return await brotli(buffer);
      default:
        return buffer;
    }
  } catch {
    // A body we cannot decompress is not fatal; checks fall back to headers.
    return buffer;
  }
}

/**
 * Issue a single HTTP request with no redirect following.
 * @returns {Promise<object>} normalized response
 */
function requestOnce(url, { method, headers, body, timeoutMs, maxBodyBytes, allowPrivate, wantBody }) {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    const isHttps = target.protocol === 'https:';
    const transport = isHttps ? https : http;
    const startedAt = Date.now();

    // Node's socket layer skips the `lookup` hook entirely when the host is
    // already an IP literal, so literals would otherwise sail past the guard.
    // Strip the brackets URL() puts around IPv6 hosts before classifying.
    const literalHost = target.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(literalHost) && !allowPrivate) {
      const verdict = classifyAddress(literalHost);
      if (!verdict.safe) {
        return reject(
          new BlockedTargetError(`Refusing to connect to ${literalHost}: ${verdict.reason}.`, {
            host: literalHost,
            address: literalHost,
            reason: verdict.reason,
          }),
        );
      }
    }

    const options = {
      method,
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port || (isHttps ? 443 : 80),
      path: `${target.pathname}${target.search}`,
      headers: { ...headers, host: target.host },
      lookup: createGuardedLookup(allowPrivate),
      // Certificate problems are findings to report, not reasons to abort:
      // a scanner that refuses to talk to a site with an expired certificate
      // can never tell you that the certificate is expired.
      rejectUnauthorized: false,
      servername: isHttps && !/^[\d.]+$/.test(target.hostname) ? target.hostname : undefined,
      agent: false,
    };

    const req = transport.request(options, (res) => {
      const chunks = [];
      let received = 0;
      let truncated = false;

      // Capture TLS details before the socket goes away.
      const socket = res.socket;
      let tlsInfo = null;
      if (isHttps && socket && typeof socket.getPeerCertificate === 'function') {
        try {
          tlsInfo = {
            protocol: socket.getProtocol?.() || null,
            cipher: socket.getCipher?.() || null,
            authorized: socket.authorized === true,
            authorizationError: socket.authorizationError
              ? String(socket.authorizationError)
              : null,
            certificate: socket.getPeerCertificate(true) || null,
          };
        } catch {
          tlsInfo = null;
        }
      }
      const remoteAddress = socket?.remoteAddress || null;

      if (!wantBody) {
        res.resume();
        res.on('end', () =>
          resolve(buildResponse({ url, res, body: Buffer.alloc(0), truncated: false, tlsInfo, remoteAddress, startedAt })),
        );
        res.on('error', reject);
        return;
      }

      res.on('data', (chunk) => {
        received += chunk.length;
        if (received > maxBodyBytes) {
          truncated = true;
          chunks.push(chunk.subarray(0, Math.max(0, chunk.length - (received - maxBodyBytes))));
          res.destroy();
          return;
        }
        chunks.push(chunk);
      });

      const finish = async () => {
        const raw = Buffer.concat(chunks);
        const body = await decompress(raw, res.headers['content-encoding']);
        resolve(
          buildResponse({ url, res, body, truncated, tlsInfo, remoteAddress, startedAt }),
        );
      };

      res.on('end', () => void finish());
      // A destroyed stream (our own truncation) emits 'close' without 'end'.
      res.on('close', () => {
        if (truncated) void finish();
      });
      res.on('error', (error) => {
        if (truncated) return void finish();
        reject(error);
      });
    });

    req.setTimeout(timeoutMs, () => {
      req.destroy(Object.assign(new Error(`Request to ${url} timed out after ${timeoutMs}ms.`), {
        code: 'ETIMEDOUT',
      }));
    });

    req.on('error', reject);
    // Active checks send form bodies; passive requests send none.
    if (body && method !== 'GET' && method !== 'HEAD') req.write(body);
    req.end();
  });
}

function buildResponse({ url, res, body, truncated, tlsInfo, remoteAddress, startedAt }) {
  const text = body.toString('utf8');
  return {
    url,
    status: res.statusCode,
    statusMessage: res.statusMessage || '',
    headers: res.headers,
    rawHeaders: res.rawHeaders,
    setCookie: res.headers['set-cookie'] || [],
    body: text,
    bodyBytes: body.length,
    truncated,
    tls: tlsInfo,
    remoteAddress,
    elapsedMs: Date.now() - startedAt,
  };
}

/**
 * Fetch a URL, following redirects manually and re-validating each hop.
 *
 * @param {string} startUrl
 * @param {object} ctx scan context supplying the queue, budget and options
 */
export async function fetchUrl(startUrl, ctx, overrides = {}) {
  const {
    method = 'GET',
    headers = {},
    body = null,
    followRedirects = true,
    wantBody = true,
  } = overrides;

  const settings = {
    method,
    headers: {
      'user-agent': config.userAgent,
      accept: '*/*',
      'accept-encoding': 'gzip, deflate, br',
      'accept-language': 'en-US,en;q=0.9',
      ...headers,
    },
    body,
    timeoutMs: ctx.timeoutMs ?? config.scan.timeoutMs,
    maxBodyBytes: ctx.maxBodyBytes ?? config.scan.maxBodyBytes,
    allowPrivate: ctx.allowPrivateTargets ?? config.allowPrivateTargets,
    wantBody,
  };

  const chain = [];
  let currentUrl = startUrl;

  for (let hop = 0; hop <= config.scan.maxRedirects; hop += 1) {
    ctx.budget.consume();
    const response = await ctx.queue.push(() => requestOnce(currentUrl, settings));
    response.redirectChain = chain.slice();

    const location = response.headers.location;
    const isRedirect = response.status >= 300 && response.status < 400 && location;

    if (!followRedirects || !isRedirect) {
      response.finalUrl = currentUrl;
      return response;
    }

    let nextUrl;
    try {
      nextUrl = new URL(location, currentUrl).toString();
    } catch {
      response.finalUrl = currentUrl;
      return response;
    }

    const nextProtocol = new URL(nextUrl).protocol;
    if (nextProtocol !== 'http:' && nextProtocol !== 'https:') {
      response.finalUrl = currentUrl;
      return response;
    }

    chain.push({ from: currentUrl, to: nextUrl, status: response.status });
    currentUrl = nextUrl;

    if (hop === config.scan.maxRedirects) {
      response.finalUrl = currentUrl;
      response.redirectLimitReached = true;
      return response;
    }
  }

  throw new Error('Unreachable redirect state.');
}

/**
 * Fetch that resolves to null instead of throwing. Used by checks that probe
 * optional paths where a connection error is simply "not there".
 */
export async function tryFetch(url, ctx, overrides = {}) {
  try {
    return await fetchUrl(url, ctx, overrides);
  } catch (error) {
    if (error.code === 'BUDGET_EXHAUSTED') throw error;
    return null;
  }
}
