/**
 * Scan orchestrator.
 *
 * Exposes the scan as an async generator of events so the same code path drives
 * the live server-sent-event stream in the browser, the CLI progress output,
 * and the test suite. Nothing about progress reporting is duplicated per client.
 *
 * A scan is deliberately bounded on three axes at once — total requests, wall
 * clock time, and per-request timeout — because the failure mode that matters
 * here is not a slow scan, it is a scan that keeps hammering someone's server.
 */

import { performance } from 'node:perf_hooks';

import config from './config.js';
import { parseTarget } from './lib/target.js';
import { registrableDomain } from './lib/domain.js';
import { discoverInjectionPoints } from './lib/inject.js';
import { resolveAndVerify } from './lib/ssrf-guard.js';
import { fetchUrl } from './lib/http-client.js';
import { RequestQueue, RequestBudget } from './lib/rate-limiter.js';
import { sortFindings, scoreFindings, createFinding, REF } from './lib/findings.js';
import { selectChecks } from './checks/index.js';

/**
 * Run a scan.
 *
 * @param {object} options
 * @param {string} options.url                 target supplied by the user
 * @param {boolean} options.authorized         explicit confirmation of authorization
 * @param {string[]} [options.checks]          subset of check ids to run
 * @param {AbortSignal} [options.signal]
 * @yields {{type: string, ...}} progress events
 */
export async function* runScan({
  url,
  authorized,
  checks: checkIds,
  active = false,
  grantedDomains = [],
  signal,
} = {}) {
  const target = parseTarget(url, { allowPrivate: config.allowPrivateTargets });

  /**
   * The authorization gate is a real precondition, not decoration.
   *
   * The one exception is a local target: you cannot meaningfully lack
   * permission to scan a server running on your own machine, and making people
   * affirm otherwise is the kind of friction that teaches them to click through
   * consent prompts. The exception is safe by construction rather than by
   * promise — local targets are only reachable at all when the scanner is in
   * local mode, so a shared deployment can never take this branch.
   */
  const selfEvident = target.isLocal && config.allowPrivateTargets;

  if (authorized !== true && !selfEvident) {
    throw Object.assign(
      new Error(
        'Authorization not confirmed. You must confirm you own this system or have explicit written ' +
          'permission to test it before a scan can run.',
      ),
      { code: 'NOT_AUTHORIZED', status: 403 },
    );
  }
  /**
   * The active-testing gate.
   *
   * Whether active mode may run at all is a per-instance policy (config.active),
   * but on a hosted instance that is not opened up for everyone, the caller must
   * additionally have proven control of this specific target. This is the one
   * place the honor system is deliberately not extended: sending attack-shaped
   * traffic to a stranger's site, from the operator's address, on nothing but a
   * checkbox, is a materially different act from reading its headers.
   */
  let activeEnabled = false;
  if (active) {
    if (!config.active.allowed) {
      throw Object.assign(
        new Error(
          'Active (intrusive) testing is disabled on this instance. It can be enabled for domains you ' +
            'verify, or run it locally where it needs no permission.',
        ),
        { code: 'ACTIVE_DISABLED', status: 403 },
      );
    }
    const targetIsOwn = target.isLocal && config.allowPrivateTargets;
    const proven = config.active.unverifiedHosted || !config.hosted || targetIsOwn ||
      grantedDomains.includes(registrableDomain(target.hostname));
    if (!proven) {
      throw Object.assign(
        new Error(
          `Active testing of ${target.hostname} requires proving you control it first. Passive checks ran; ` +
            'verify the domain to enable intrusive testing.',
        ),
        { code: 'ACTIVE_VERIFICATION_REQUIRED', status: 403 },
      );
    }
    activeEnabled = true;
  }

  const startedAt = Date.now();
  const startedPerf = performance.now();

  const selected = selectChecks(checkIds, activeEnabled);

  // Active scans issue many more requests and are given a correspondingly larger
  // budget and wall-clock allowance.
  const maxRequests = activeEnabled ? config.active.maxRequests : config.scan.maxRequests;
  const maxDurationMs = activeEnabled ? config.active.maxDurationMs : config.scan.maxDurationMs;

  const budget = new RequestBudget(maxRequests);
  const queue = new RequestQueue({
    concurrency: config.scan.concurrency,
    delayMs: config.scan.requestDelayMs,
  });

  const ctx = {
    target,
    queue,
    budget,
    signal,
    active: activeEnabled,
    maxInjectionPoints: config.active.maxInjectionPoints,
    maxProbePaths: config.active.maxProbePaths,
    authBruteAttempts: config.active.authBruteAttempts,
    timeoutMs: config.scan.timeoutMs,
    maxBodyBytes: config.scan.maxBodyBytes,
    allowPrivateTargets: config.allowPrivateTargets,
    baseline: null,
    injectionPoints: [],
  };

  yield {
    type: 'scan:start',
    target: target.url.toString(),
    origin: target.origin,
    hostname: target.hostname,
    checks: selected.map((check) => ({ id: check.id, title: check.title })),
    startedAt: new Date(startedAt).toISOString(),
    active: activeEnabled,
    limits: {
      maxRequests,
      timeoutMs: config.scan.timeoutMs,
      maxDurationMs,
      requestDelayMs: config.scan.requestDelayMs,
    },
  };

  // Resolve and vet the hostname before any check runs, so an unreachable or
  // internal target fails immediately with a clear message.
  yield { type: 'scan:phase', phase: 'resolving', message: `Resolving ${target.hostname}…` };
  const addresses = await resolveAndVerify(target.hostname, {
    allowPrivate: config.allowPrivateTargets,
  });
  yield { type: 'scan:resolved', addresses };

  yield { type: 'scan:phase', phase: 'baseline', message: `Fetching ${target.url}…` };
  try {
    // fetchUrl queues and counts each hop itself. Wrapping it in another
    // queue.push would make the outer task hold a slot while the inner one
    // waits for the same queue — an instant deadlock at concurrency 1.
    ctx.baseline = await fetchUrl(target.url.toString(), ctx);
  } catch (error) {
    throw Object.assign(
      new Error(`Could not reach ${target.url}: ${error.message}`),
      { code: 'TARGET_UNREACHABLE', status: 502, cause: error },
    );
  }

  yield {
    type: 'scan:baseline',
    status: ctx.baseline.status,
    finalUrl: ctx.baseline.finalUrl,
    redirects: ctx.baseline.redirectChain,
    server: ctx.baseline.headers.server || null,
    contentType: ctx.baseline.headers['content-type'] || null,
    bytes: ctx.baseline.bodyBytes,
    elapsedMs: ctx.baseline.elapsedMs,
  };

  // Discover injection points once, from the baseline, so every active check
  // shares one parsed view of where the application accepts input.
  if (activeEnabled) {
    try {
      // Query params come from the requested URL (a redirect endpoint drops its
      // own params from the final URL); forms resolve against the final URL.
      const requestedUrl = new URL(target.url.toString());
      const finalUrl = new URL(ctx.baseline.finalUrl || target.url.toString());
      ctx.injectionPoints = discoverInjectionPoints(requestedUrl, ctx.baseline.body || '', finalUrl);
    } catch {
      ctx.injectionPoints = [];
    }
    yield {
      type: 'scan:discovery',
      injectionPoints: ctx.injectionPoints.length,
      message:
        ctx.injectionPoints.length > 0
          ? `Found ${ctx.injectionPoints.length} input point(s) to probe.`
          : 'No query parameters or form fields found to probe; active checks will be limited.',
    };
  }

  const findings = [];
  const checkResults = [];

  // Scanning an error page produces misleading results: its headers and body
  // often have nothing to do with the real application. Say so up front rather
  // than letting the user read a report about a maintenance page.
  if (ctx.baseline.status >= 400) {
    findings.push(
      createFinding({
        check: 'summary',
        title: `Target returned HTTP ${ctx.baseline.status} for the scanned URL`,
        severity: 'info',
        impact:
          'The page used as the basis for this scan was an error response, not normal application content. ' +
          'Error pages are frequently served by a different layer — a load balancer, a maintenance page, a ' +
          'WAF — with their own headers, so findings below may describe that layer rather than your ' +
          'application, and genuine issues on the real pages may be missed entirely.',
        remediation:
          'Confirm the URL is correct and the site is up, then re-scan. If the target requires authentication ' +
          'or blocks unfamiliar clients, scan a publicly reachable page instead.',
        evidence: `GET ${ctx.baseline.finalUrl} -> ${ctx.baseline.status} ${ctx.baseline.statusMessage}`,
        references: [REF.owaspMisconfig],
        confidence: 'high',
      }),
    );
  }

  for (const [index, check] of selected.entries()) {
    if (signal?.aborted) {
      yield { type: 'scan:aborted', reason: 'Client disconnected.' };
      return;
    }

    const elapsed = performance.now() - startedPerf;
    if (elapsed > maxDurationMs) {
      yield {
        type: 'scan:limit',
        limit: 'duration',
        message: `Time budget of ${Math.round(maxDurationMs / 1000)}s reached; remaining checks skipped.`,
        skipped: selected.slice(index).map((c) => c.id),
      };
      break;
    }

    if (budget.exhausted) {
      yield {
        type: 'scan:limit',
        limit: 'requests',
        message: `Request budget of ${budget.max} reached; remaining checks skipped.`,
        skipped: selected.slice(index).map((c) => c.id),
      };
      break;
    }

    yield {
      type: 'check:start',
      id: check.id,
      title: check.title,
      description: check.description,
      index,
      total: selected.length,
    };

    const checkStarted = performance.now();
    try {
      const produced = (await check.run(ctx)) || [];
      findings.push(...produced);
      checkResults.push({ id: check.id, status: 'ok', findings: produced.length });
      yield {
        type: 'check:done',
        id: check.id,
        title: check.title,
        findings: produced,
        count: produced.length,
        elapsedMs: Math.round(performance.now() - checkStarted),
      };
    } catch (error) {
      if (error.code === 'BUDGET_EXHAUSTED') {
        checkResults.push({ id: check.id, status: 'partial', error: error.message });
        yield { type: 'check:error', id: check.id, title: check.title, message: error.message, fatal: false };
        continue;
      }
      checkResults.push({ id: check.id, status: 'error', error: error.message });
      yield {
        type: 'check:error',
        id: check.id,
        title: check.title,
        message: error.message,
        fatal: false,
      };
    }
  }

  // A completely clean result deserves an explicit note rather than an empty
  // page, and the caveat about passive scanning belongs in the report itself.
  if (findings.length === 0) {
    findings.push(
      createFinding({
        check: 'summary',
        title: 'No issues detected by the checks that were run',
        severity: 'info',
        impact:
          'None of the passive checks in this scan raised a finding. That is a good sign, but it is a ' +
          'statement about this specific set of externally observable checks — not a clean bill of health. ' +
          'Authentication logic, access control, injection flaws, and business logic cannot be assessed from ' +
          'the outside without testing the application itself.',
        remediation:
          'Complement this scan with authenticated testing, dependency scanning, and code review. The OWASP ' +
          'Web Security Testing Guide sets out a methodology for the parts a passive scan cannot reach.',
        references: [REF.owaspTop10, REF.owaspCheatSheets],
        confidence: 'high',
      }),
    );
  }

  const sorted = sortFindings(findings);
  const { score, grade, counts } = scoreFindings(sorted);
  const finishedAt = Date.now();

  const report = {
    target: {
      url: target.url.toString(),
      origin: target.origin,
      hostname: target.hostname,
      port: target.port,
      scheme: target.isHttps ? 'https' : 'http',
      addresses,
      finalUrl: ctx.baseline.finalUrl,
      redirects: ctx.baseline.redirectChain,
    },
    summary: {
      score,
      grade,
      counts,
      total: sorted.length,
      actionable: sorted.filter((f) => f.severity !== 'info').length,
    },
    findings: sorted,
    checks: checkResults,
    meta: {
      scanner: 'Sentinel Scanner',
      version: '1.0.0',
      mode: activeEnabled ? 'active' : 'passive',
      injectionPoints: ctx.injectionPoints.length,
      startedAt: new Date(startedAt).toISOString(),
      finishedAt: new Date(finishedAt).toISOString(),
      durationMs: finishedAt - startedAt,
      requestsIssued: budget.used,
      requestBudget: budget.max,
      userAgent: config.userAgent,
      disclaimer: activeEnabled
        ? 'Active assessment. Crafted but non-destructive input (injection markers, traversal sequences, ' +
          'redirect and header probes), bounded content-discovery (path brute forcing), and a small burst of ' +
          'deliberately-invalid login attempts to test brute-force protections were sent to see how the ' +
          'application handles them. No destructive payloads were used, no real credentials were guessed or ' +
          'cracked (the login probes use random, non-existent usernames so no account can be locked out), and ' +
          'no denial-of-service load was generated. Findings may include false positives; verify manually ' +
          'before acting. Absence of findings does not mean the target is secure.'
        : 'Passive assessment only. No exploitation, brute forcing, or intrusive testing was performed. ' +
          'Findings are externally observable indicators and may include false positives; verify manually ' +
          'before acting. Absence of findings does not mean the target is secure.',
    },
  };

  yield { type: 'scan:complete', report };
}

/** Convenience wrapper that drains the generator and returns just the report. */
export async function scan(options) {
  let report = null;
  for await (const event of runScan(options)) {
    if (event.type === 'scan:complete') report = event.report;
  }
  if (!report) throw new Error('Scan did not produce a report.');
  return report;
}
