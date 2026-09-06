/**
 * Central runtime configuration.
 *
 * Every value can be overridden with an environment variable so operators can
 * tune politeness / safety without editing code. Defaults are deliberately
 * conservative: this tool is meant to be gentle on the targets it inspects.
 */

const bool = (value, fallback) => {
  if (value === undefined) return fallback;
  return /^(1|true|yes|on)$/i.test(String(value).trim());
};

const int = (value, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) => {
  const parsed = Number.parseInt(value, 10);
  if (Number.isNaN(parsed)) return fallback;
  return Math.min(Math.max(parsed, min), max);
};

const host = process.env.HOST || '127.0.0.1';

/**
 * True when this process is running on someone else's infrastructure, serving
 * requests from the public internet.
 *
 * This check exists because local mode is inferred from the bind address, and
 * a serverless platform never sets one. Without it, a deployment to Vercel
 * would fall through to the `127.0.0.1` default, conclude it was a developer
 * laptop, and hand every visitor on the internet the ability to scan private
 * address space and the platform's own instance metadata endpoint. Guessing
 * "local" is the safe default on a laptop and the worst possible default here,
 * so the environment gets to say so explicitly.
 */
const isManagedRuntime = Boolean(
  process.env.VERCEL ||
    process.env.NETLIFY ||
    process.env.AWS_LAMBDA_FUNCTION_NAME ||
    process.env.FUNCTIONS_WORKER_RUNTIME ||
    process.env.K_SERVICE ||
    process.env.DYNO ||
    process.env.RENDER ||
    process.env.FLY_APP_NAME ||
    process.env.CF_PAGES,
);

/**
 * True when the scanner is reachable only from the machine it runs on.
 *
 * This distinction decides whether private targets are allowed, and it is the
 * honest one. The SSRF guard exists to stop a *shared* scanner being used to
 * reach networks its users cannot otherwise reach. On a developer's own laptop
 * there is no such boundary to cross: they already have localhost. Refusing to
 * scan their dev server there buys no security and blocks the single most
 * common reason to reach for this tool.
 *
 * Bind to anything other than loopback — or run anywhere the public can reach
 * — and the calculus changes immediately, so the protections come back on.
 */
const isLoopbackHost =
  !isManagedRuntime && /^(127\.\d+\.\d+\.\d+|::1|localhost)$/i.test(host);

export const config = {
  port: int(process.env.PORT, 3000, { min: 1, max: 65535 }),
  host,

  /** Reachable only from this machine: private targets are the user's own. */
  localMode: isLoopbackHost,

  /** Running on a hosting platform, serving the public internet. */
  hosted: isManagedRuntime,

  /**
   * Signing key for domain-ownership challenges and grants.
   *
   * Must be stable: a serverless deployment recomputes challenge tokens on
   * every cold start, so a rotating key would invalidate DNS records users
   * already added. Only needed where verification runs, which is hosted
   * instances; a laptop never asks anyone to prove anything.
   */
  get secret() {
    // A getter rather than a captured value: read at point of use, so a secret
    // injected after module load still takes effect, and so tests can exercise
    // the missing-secret path without defeating the module cache.
    return process.env.SENTINEL_SECRET || null;
  },

  /**
   * Require proof of control over a domain before scanning it.
   *
   * Off by default everywhere: the operator's chosen posture is that the
   * authorization statement is taken at face value. That makes the checkbox
   * the actual control rather than a formality, so the wording in the UI and
   * the CLI is deliberately unambiguous about what the user is asserting.
   *
   * The machinery still exists and still works. Set REQUIRE_VERIFICATION=true
   * (with SENTINEL_SECRET) to switch a public instance over to demanding a DNS
   * record or a well-known file, which is worth doing if an instance ever
   * starts attracting traffic aimed at other people's sites.
   */
  requireVerification: bool(process.env.REQUIRE_VERIFICATION, false),

  /**
   * Whether the scanner may connect to loopback, private, link-local, and other
   * reserved address space.
   *
   * Defaults to on in local mode and off otherwise. Setting the environment
   * variable overrides the default in either direction, so an operator can
   * lock down a local instance or deliberately open up a lab one.
   */
  allowPrivateTargets: isManagedRuntime
    ? // On a hosting platform the ordinary variable is ignored on purpose: the
      // blast radius of getting this wrong is every visitor gaining access to
      // the platform's internal network. Opening it up takes a variable whose
      // name cannot be set by accident or copied from a laptop's .env.
      bool(process.env.ALLOW_PRIVATE_TARGETS_UNSAFE, false)
    : bool(process.env.ALLOW_PRIVATE_TARGETS, isLoopbackHost),

  scan: {
    concurrency: int(process.env.SCAN_CONCURRENCY, isManagedRuntime ? 6 : 4, { min: 1, max: 16 }),
    requestDelayMs: int(
      process.env.SCAN_REQUEST_DELAY_MS,
      isManagedRuntime ? 80 : 150,
      { min: 0, max: 10_000 },
    ),
    timeoutMs: int(process.env.SCAN_TIMEOUT_MS, isManagedRuntime ? 6_000 : 10_000, {
      min: 1_000,
      max: 60_000,
    }),
    maxRequests: int(process.env.SCAN_MAX_REQUESTS, isManagedRuntime ? 45 : 80, {
      min: 1,
      max: 500,
    }),
    maxRedirects: int(process.env.SCAN_MAX_REDIRECTS, 5, { min: 0, max: 10 }),
    /** Response bodies are truncated past this many bytes; we only need to sniff. */
    maxBodyBytes: int(process.env.SCAN_MAX_BODY_BYTES, 512 * 1024, { min: 4096 }),
    /**
     * Total wall-clock budget for one scan.
     *
     * On a hosting platform this must stay comfortably below the function's own
     * timeout. Overshooting does not produce a slow scan, it produces a 504 and
     * no report at all, because the platform kills the process mid-response.
     * Finishing early with the checks that fit is strictly better than that.
     */
    maxDurationMs: int(
      process.env.SCAN_MAX_DURATION_MS,
      // 8s survives even the strictest free-tier function cap. A full scan of a
      // typical site takes about 3s, so this is roughly 2.5x headroom rather
      // than a real constraint; raise it with the env var on a paid plan.
      isManagedRuntime ? 8_000 : 120_000,
      { min: 5_000 },
    ),
  },

  /**
   * Active (intrusive) testing.
   *
   * Passive checks read what the target already returns. Active checks send
   * crafted input — injection markers, traversal sequences, redirect payloads —
   * to see how the application handles it. That is genuinely more thorough and
   * genuinely more intrusive: it is traffic the target's own logs will record
   * as attack-shaped, so it is opt-in per scan, never the default.
   *
   * The payloads are detection-grade, not weaponized: unique benign markers and
   * read-only probes, never destructive input, credential guessing, or load
   * intended to degrade the target.
   */
  active: {
    /**
     * Whether active checks may run at all on this instance.
     *
     * Free on a laptop or via the CLI — that is the primary place real
     * penetration testing happens. On a public instance it is a different
     * matter: firing injection payloads at an arbitrary site, from the
     * operator's own address, on nothing but a checkbox, is the operator
     * attacking that site. So a hosted instance permits active testing only
     * where the caller has proven they control the target (verification), or
     * where the operator has explicitly accepted the risk for everyone.
     */
    allowed: isManagedRuntime
      ? bool(process.env.ALLOW_ACTIVE_UNVERIFIED, false) ||
        bool(process.env.REQUIRE_VERIFICATION, false)
      : bool(process.env.ALLOW_ACTIVE, true),

    /**
     * True when a hosted instance will run active checks for anyone who ticks
     * the box, with no proof of control. Off by default, and loudly so.
     */
    unverifiedHosted: isManagedRuntime && bool(process.env.ALLOW_ACTIVE_UNVERIFIED, false),

    /** Active scans issue far more requests; give them a larger budget. */
    maxRequests: int(process.env.SCAN_ACTIVE_MAX_REQUESTS, isManagedRuntime ? 120 : 400, {
      min: 20,
      max: 2000,
    }),

    maxDurationMs: int(
      process.env.SCAN_ACTIVE_MAX_DURATION_MS,
      isManagedRuntime ? 12_000 : 300_000,
      { min: 5_000 },
    ),

    /** Cap how many injection points any single check will probe. */
    maxInjectionPoints: int(process.env.SCAN_MAX_INJECTION_POINTS, 25, { min: 1, max: 200 }),

    /** Cap how many extra paths the discovery/brute checks will request. */
    maxProbePaths: int(process.env.SCAN_MAX_PROBE_PATHS, isManagedRuntime ? 40 : 150, {
      min: 5,
      max: 1000,
    }),

    /**
     * How many deliberately-invalid login attempts the brute-force-protection
     * check sends before concluding the endpoint is unthrottled.
     *
     * Kept small on purpose: the check tests whether a defence *exists*, not
     * whether a password can be cracked, so a handful of attempts is enough to
     * see rate limiting, lockout, or a CAPTCHA appear. The usernames are random
     * and non-existent, so no real account can be locked out by running it.
     */
    authBruteAttempts: int(process.env.SCAN_AUTH_BRUTE_ATTEMPTS, isManagedRuntime ? 5 : 8, {
      min: 3,
      max: 25,
    }),
  },

  /**
   * Identifies the scanner honestly in every request. Security scanners that
   * disguise themselves as browsers make life harder for the people running
   * the target, and honest identification is part of scanning in good faith.
   */
  userAgent:
    process.env.SCAN_USER_AGENT ||
    'Sentinel-Scanner/1.0 (+passive security assessment; authorized use only)',
};

export default config;
