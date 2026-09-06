/**
 * Active brute-force-protection testing.
 *
 * The single most exploited weakness in real breaches is not an exotic bug — it
 * is a login form that lets an attacker guess forever. Credential stuffing and
 * password spraying only work because so many endpoints apply no rate limiting,
 * lockout, or CAPTCHA. This check tests whether that defence *exists*.
 *
 * It does that the only way an external test can — by actually sending a small,
 * bounded burst of login attempts and watching for a throttling response — while
 * staying firmly detection-grade:
 *
 *   - The usernames are random and non-existent (`sentinel-probe-…`), so the
 *     probe can never lock out a real account, and the passwords are junk. The
 *     goal is to observe the *server's* behaviour, never to gain access.
 *   - The number of attempts is small and configurable
 *     (`config.active.authBruteAttempts`, default 8), spaced by the shared rate
 *     limiter and capped by the request budget. This is not a password attack;
 *     it is a handful of requests to see whether the tenth would have been
 *     refused.
 *   - It reports the *absence of a control*, at medium confidence, and says so:
 *     some defences only trigger at a higher threshold, so a clean result here
 *     is "no throttling seen in N attempts", not "no protection anywhere".
 */

import { createFinding, REF } from '../../lib/findings.js';
import { tryFetch } from '../../lib/http-client.js';
import { marker } from '../../lib/inject.js';
import { isHtml } from '../../lib/parse.js';

/** Common login paths to look at when the scanned page has no login form itself. */
const LOGIN_PATHS = ['/login', '/admin/login', '/users/sign_in', '/wp-login.php', '/signin', '/auth/login'];

/** Names that identify the username/identifier field of a login form. */
const USERNAME_HINT = /(^|[_-])(user(name)?|email|login|account|identifier|e-?mail|phone|uid)([_-]|$)/i;

/**
 * A response is a throttling / lockout / CAPTCHA signal — the thing a login
 * endpoint with brute-force protection does. Checked on status, standard
 * headers, and the visible body.
 */
function throttleSignal(response) {
  if (!response) return null;
  if (response.status === 429) return `HTTP 429 Too Many Requests`;
  if (response.status === 503 && response.headers['retry-after']) return 'HTTP 503 with Retry-After';
  if (response.headers['retry-after']) return `Retry-After: ${response.headers['retry-after']}`;

  const body = response.body || '';
  const pattern =
    /rate.?limit|too many (attempts|requests|failed|login)|slow down|try again (later|in\s|after)|temporarily (locked|blocked|disabled|unavailable)|account (is )?(locked|disabled|suspended)|locked out|has been locked|captcha|recaptcha|hcaptcha|are you (a )?human|unusual (activity|traffic)|verify you are/i;
  const match = body.match(pattern);
  if (match) return `body mentions "${match[0]}"`;
  return null;
}

/**
 * Statuses that read as a normal "wrong credentials" answer, i.e. the endpoint
 * genuinely processed a login attempt. A consistent 400/403/419 instead usually
 * means CSRF-token or validation rejection, which we deliberately do not treat
 * as "no protection" — it would be a guess, and a guess is worse than silence.
 */
function looksLikeAuthFailure(status) {
  return status === 200 || status === 302 || status === 303 || status === 401 || status === 422;
}

/** Pull login forms (those with a password field) out of an HTML string. */
function findLoginForms(html, baseUrl) {
  const forms = [];
  for (const match of String(html).matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attrs = match[1];
    const inner = match[2];
    const fields = extractFields(inner);
    const password = fields.find((f) => f.type === 'password' && f.name);
    if (!password) continue;

    const actionAttr = /\baction\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
    const methodAttr = /\bmethod\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
    const rawAction = actionAttr ? (actionAttr[2] ?? actionAttr[3] ?? actionAttr[4] ?? '') : '';

    let action;
    try {
      action = new URL(rawAction || baseUrl, baseUrl).toString();
    } catch {
      continue;
    }
    const method = (methodAttr ? (methodAttr[2] ?? methodAttr[3] ?? methodAttr[4] ?? 'GET') : 'GET')
      .trim()
      .toUpperCase();

    forms.push({ action, method: method === 'POST' ? 'POST' : 'GET', fields, password });
  }
  return forms;
}

/** Extract input/select/textarea fields (name, type, value) from a form body. */
function extractFields(inner) {
  const fields = [];
  for (const tag of String(inner).matchAll(/<(input|textarea|select)\b([^>]*)>/gi)) {
    const a = tag[2];
    const name = /\bname\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(a);
    const type = /\btype\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(a);
    const value = /\bvalue\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(a);
    fields.push({
      name: name ? (name[2] ?? name[3] ?? name[4] ?? '') : '',
      type: (type ? (type[2] ?? type[3] ?? type[4] ?? 'text') : 'text').toLowerCase(),
      value: value ? (value[2] ?? value[3] ?? value[4] ?? '') : '',
    });
  }
  return fields;
}

/** Choose the field that carries the username/identifier. */
function usernameField(form) {
  const named = form.fields.find((f) => f.name && USERNAME_HINT.test(f.name) && f.type !== 'password');
  if (named) return named;
  return form.fields.find(
    (f) => f.name && ['text', 'email', 'tel', ''].includes(f.type) && f.type !== 'password',
  );
}

/** Build the request body for one attempt: real fields, bogus credentials. */
function attemptParams(form, username) {
  const params = {};
  for (const field of form.fields) {
    if (!field.name) continue;
    // Preserve hidden fields (CSRF tokens, flow ids) at their baseline values.
    params[field.name] = field.value || '';
  }
  const user = usernameField(form);
  if (user) params[user.name] = `sentinel-probe-${username}`;
  params[form.password.name] = `wrong-${username}-${Date.now().toString(36)}`;
  return params;
}

/** Send one deliberately-invalid login attempt. */
async function attemptLogin(form, ctx) {
  const username = marker('');
  const params = attemptParams(form, username);

  if (form.method === 'POST') {
    const body = new URLSearchParams(params).toString();
    return tryFetch(form.action, ctx, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'content-length': String(Buffer.byteLength(body)),
      },
      body,
      followRedirects: false,
    });
  }

  const target = new URL(form.action);
  for (const [key, value] of Object.entries(params)) target.searchParams.set(key, value);
  return tryFetch(target.toString(), ctx, { followRedirects: false });
}

/**
 * Locate a login form: prefer one on the scanned page, otherwise fetch a few
 * common login paths and look there. Returns the first form found, or null.
 */
async function locateLoginForm(ctx, origin) {
  const baselineHtml = ctx.baseline && isHtml(ctx.baseline) ? ctx.baseline.body || '' : '';
  const base = ctx.baseline?.finalUrl || ctx.target.url.toString();
  const onPage = findLoginForms(baselineHtml, base);
  if (onPage.length) return onPage[0];

  for (const path of LOGIN_PATHS) {
    if (ctx.budget.remaining <= ctx.authBruteAttempts + 3 || ctx.signal?.aborted) break;
    const response = await tryFetch(`${origin}${path}`, ctx, {});
    if (!response || response.status !== 200 || !isHtml(response)) continue;
    const forms = findLoginForms(response.body || '', response.finalUrl || `${origin}${path}`);
    if (forms.length) return forms[0];
  }
  return null;
}

export default {
  id: 'active-auth-bruteforce',
  title: 'Brute-force protection',
  description:
    'Tests whether a login endpoint throttles repeated failed attempts (rate limiting, lockout, CAPTCHA).',
  active: true,

  async run(ctx) {
    const attempts = ctx.authBruteAttempts ?? 8;
    // Need headroom for the burst plus the form-discovery fetches.
    if (ctx.budget.remaining <= attempts + 2 || ctx.signal?.aborted) return [];

    const origin = new URL(ctx.baseline?.finalUrl || ctx.target.url.toString()).origin;
    const form = await locateLoginForm(ctx, origin);
    if (!form) return []; // No login surface reachable — nothing to test.

    const statuses = [];
    let protectedBy = null;
    let processed = 0;

    for (let i = 0; i < attempts; i += 1) {
      if (ctx.budget.remaining <= 2 || ctx.signal?.aborted) break;
      const response = await attemptLogin(form, ctx);
      if (!response) continue;
      statuses.push(response.status);

      // An endpoint answering 404/405 to our POST is not really a login handler.
      if (response.status === 404 || response.status === 405) continue;
      processed += 1;

      const signal = throttleSignal(response);
      if (signal) {
        protectedBy = signal;
        break;
      }
    }

    // Protection kicked in: the endpoint defends itself. Good — nothing to report.
    if (protectedBy) return [];

    // Only conclude "no protection" when the endpoint actually processed the
    // attempts and answered like an auth failure would. A wall of CSRF/validation
    // rejections is inconclusive, and reporting it would be a false positive.
    const authFailures = statuses.filter(looksLikeAuthFailure).length;
    if (processed < Math.min(attempts, 3) || authFailures < processed) return [];

    return [
      createFinding({
        check: 'active-auth-bruteforce',
        title: 'Login endpoint has no brute-force protection',
        severity: 'medium',
        confidence: 'medium',
        impact:
          `The login form at ${form.action} accepted ${statuses.length} failed sign-in attempts in quick ` +
          'succession without any rate limiting, account lockout, or CAPTCHA appearing. That is the ' +
          'precondition for credential stuffing and password spraying: an attacker can keep guessing as fast ' +
          'as the server will answer. Because the probe used random, non-existent usernames, no real account ' +
          'was affected — treat this as "the control is missing", and confirm the exact threshold by hand.',
        remediation:
          'Add layered brute-force protection to authentication:\n' +
          '  - Rate limit by IP and by account, with an increasing delay after repeated failures.\n' +
          '  - Apply a temporary lockout or step-up challenge (CAPTCHA) after a small number of failures, ' +
          'designed so it cannot itself be used to lock a victim out (throttle rather than hard-lock, or ' +
          'lock the session/IP rather than the account).\n' +
          '  - Offer and encourage multi-factor authentication.\n' +
          '  - Check credentials against known-breached-password lists and monitor for failed-login spikes.',
        evidence:
          `${form.method} ${form.action}\n` +
          `Sent ${statuses.length} invalid login attempt(s) with random usernames (sentinel-probe-…).\n` +
          `Response statuses: ${statuses.join(', ') || 'none'}\n` +
          'No HTTP 429, Retry-After, lockout, or CAPTCHA response was observed.',
        references: [REF.owaspAuth, REF.owaspCredentialStuffing, REF.owaspTop10],
        target: form.action,
      }),
    ];
  },
};
