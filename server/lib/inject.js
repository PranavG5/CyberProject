/**
 * Injection-point discovery and the payload harness that active checks share.
 *
 * "Active" testing means sending crafted input and observing how the
 * application reacts, so it needs two things this module provides: a list of
 * places input is accepted (query parameters and form fields), and a
 * disciplined way to send one probe into one of those places and compare the
 * result against an untouched baseline.
 *
 * Two principles run through all of it:
 *
 *   - Non-destructive. Markers are unique, benign, and read-only. Nothing here
 *     writes data, guesses credentials, or sends load meant to degrade a
 *     target. The goal is to detect a flaw, not to exploit it.
 *   - Baseline-relative. A reflected marker or an error string only counts when
 *     it appears in the probe response and did *not* appear in the baseline.
 *     That is what separates a real finding from a site that happens to echo
 *     everything, or always renders the same error page.
 */

import crypto from 'node:crypto';

import { fetchUrl, tryFetch } from './http-client.js';
import { extractAttributes } from './parse.js';

/** A random, harmless token that will not occur naturally in a response. */
export function marker(prefix = 'szx') {
  return `${prefix}${crypto.randomBytes(5).toString('hex')}`;
}

/**
 * Discover the places a request accepts input.
 *
 * Query parameters are taken from `requestedUrl` — the URL the user asked to
 * scan — not from the final URL after redirects. That distinction matters
 * precisely for the endpoints active testing most wants to reach: an open
 * redirect at /go?next=… answers with a 302, so the baseline's final URL has
 * dropped the very parameter that makes it interesting.
 *
 * @param {URL} requestedUrl   the URL that was requested (keeps its query)
 * @param {string} html        the baseline response body, if any
 * @param {URL} [formBaseUrl]  base for resolving relative form actions (the
 *                             final URL, if the request redirected)
 * @returns {Array<{kind: string, method: string, action: string, param: string, params: object}>}
 *   one entry per (endpoint, parameter) pair worth probing
 */
export function discoverInjectionPoints(requestedUrl, html, formBaseUrl = requestedUrl) {
  const points = [];
  const seen = new Set();

  const add = (point) => {
    const key = `${point.method} ${point.action} ${point.param}`;
    if (seen.has(key)) return;
    seen.add(key);
    points.push(point);
  };

  // 1. Query parameters present on the requested URL.
  for (const [param] of requestedUrl.searchParams) {
    add({
      kind: 'query',
      method: 'GET',
      action: `${requestedUrl.origin}${requestedUrl.pathname}`,
      param,
      params: Object.fromEntries(requestedUrl.searchParams),
    });
  }

  // 2. Form fields. A form with no named inputs is nothing to probe.
  if (html) {
    for (const form of parseForms(html, formBaseUrl)) {
      const baseParams = {};
      for (const field of form.fields) {
        if (field.name) baseParams[field.name] = field.value || 'test';
      }
      for (const field of form.fields) {
        if (!field.name) continue;
        // Buttons and hidden CSRF-token fields are not user input worth fuzzing.
        if (field.type === 'submit' || field.type === 'button' || field.type === 'file') continue;
        add({
          kind: 'form',
          method: form.method,
          action: form.action,
          param: field.name,
          params: baseParams,
        });
      }
    }
  }

  return points;
}

/** Pull forms and their fields out of an HTML string. */
function parseForms(html, baseUrl) {
  const forms = [];
  const formPattern = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;

  for (const match of html.matchAll(formPattern)) {
    const attrs = match[1];
    const inner = match[2];

    const actionAttr = /\baction\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
    const methodAttr = /\bmethod\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);

    const rawAction = actionAttr ? (actionAttr[2] ?? actionAttr[3] ?? actionAttr[4] ?? '') : '';
    let action;
    try {
      action = new URL(rawAction || baseUrl.href, baseUrl.href);
      action.hash = '';
    } catch {
      continue;
    }

    const method = (
      methodAttr ? (methodAttr[2] ?? methodAttr[3] ?? methodAttr[4] ?? 'GET') : 'GET'
    )
      .trim()
      .toUpperCase();

    const fields = [];
    for (const field of extractInputs(inner)) fields.push(field);

    forms.push({ method: method === 'POST' ? 'POST' : 'GET', action: action.toString(), fields });
  }

  return forms;
}

/** Extract input/select/textarea fields from a form body. */
function extractInputs(inner) {
  const fields = [];

  for (const tag of inner.matchAll(/<(input|textarea|select)\b([^>]*)>/gi)) {
    const attrs = tag[2];
    const nameMatch = /\bname\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
    const typeMatch = /\btype\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
    const valueMatch = /\bvalue\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
    fields.push({
      name: nameMatch ? (nameMatch[2] ?? nameMatch[3] ?? nameMatch[4] ?? '') : '',
      type: (typeMatch ? (typeMatch[2] ?? typeMatch[3] ?? typeMatch[4] ?? 'text') : 'text').toLowerCase(),
      value: valueMatch ? (valueMatch[2] ?? valueMatch[3] ?? valueMatch[4] ?? '') : '',
    });
  }

  return fields;
}

/**
 * Send one probe: set `param` to `payload` on the given point, leaving the
 * other parameters at their baseline values, and return the response.
 *
 * Goes through the guarded HTTP client, so SSRF protection and the request
 * budget apply to active traffic exactly as they do to passive traffic.
 *
 * @returns {Promise<object|null>} the normalized response, or null on error
 */
export async function probe(point, payload, ctx) {
  const params = { ...point.params, [point.param]: payload };

  if (point.method === 'POST') {
    const body = new URLSearchParams(params).toString();
    return tryFetch(point.action, ctx, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'content-length': String(Buffer.byteLength(body)),
      },
      body,
      followRedirects: false,
    });
  }

  const target = new URL(point.action);
  for (const [key, value] of Object.entries(params)) target.searchParams.set(key, value);
  return tryFetch(target.toString(), ctx, { followRedirects: false });
}

/**
 * Fetch the unmodified point once, to compare probes against.
 *
 * A value that already appears here — an error page the app always shows, a
 * string it always echoes — must not be counted as caused by our payload.
 */
export async function baselineFor(point, ctx) {
  try {
    if (point.method === 'POST') {
      const body = new URLSearchParams(point.params).toString();
      return await fetchUrl(point.action, ctx, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          'content-length': String(Buffer.byteLength(body)),
        },
        body,
        followRedirects: false,
      });
    }
    const target = new URL(point.action);
    for (const [key, value] of Object.entries(point.params)) target.searchParams.set(key, value);
    return await fetchUrl(target.toString(), ctx, { followRedirects: false });
  } catch {
    return null;
  }
}

/**
 * Probe with a value that is already percent-encoded, sent verbatim.
 *
 * Some payloads must reach the server as specific bytes — a CRLF test needs the
 * server to receive `%0d%0a`, not the `%250d%250a` that URLSearchParams would
 * produce by re-encoding the percent signs. This builds the query string by
 * hand so the raw value survives, while still routing through the guarded
 * client so SSRF protection and the budget apply.
 *
 * GET only; a raw body probe is not needed by any current check.
 */
export async function probeRawQuery(point, rawValue, ctx) {
  const base = new URL(point.action);
  const pairs = [];
  for (const [key, value] of Object.entries(point.params)) {
    if (key === point.param) continue;
    pairs.push(`${encodeURIComponent(key)}=${encodeURIComponent(value)}`);
  }
  pairs.push(`${encodeURIComponent(point.param)}=${rawValue}`);
  const url = `${base.origin}${base.pathname}?${pairs.join('&')}`;
  return tryFetch(url, ctx, { followRedirects: false });
}

/** A short, readable label for a probed point, for use in evidence. */
export function describePoint(point) {
  return `${point.method} ${point.action} (parameter "${point.param}")`;
}
