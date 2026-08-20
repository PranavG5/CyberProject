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

export const config = {
  port: int(process.env.PORT, 3000, { min: 1, max: 65535 }),
  host: process.env.HOST || '127.0.0.1',

  /**
   * When false (the default) the scanner refuses to connect to loopback,
   * private, link-local, and other reserved address space. This is what stops
   * the scanner from being turned into a server-side request forgery pivot
   * against the operator's own internal network or cloud metadata service.
   */
  allowPrivateTargets: bool(process.env.ALLOW_PRIVATE_TARGETS, false),

  scan: {
    concurrency: int(process.env.SCAN_CONCURRENCY, 4, { min: 1, max: 16 }),
    requestDelayMs: int(process.env.SCAN_REQUEST_DELAY_MS, 150, { min: 0, max: 10_000 }),
    timeoutMs: int(process.env.SCAN_TIMEOUT_MS, 10_000, { min: 1_000, max: 60_000 }),
    maxRequests: int(process.env.SCAN_MAX_REQUESTS, 80, { min: 1, max: 500 }),
    maxRedirects: int(process.env.SCAN_MAX_REDIRECTS, 5, { min: 0, max: 10 }),
    /** Response bodies are truncated past this many bytes; we only need to sniff. */
    maxBodyBytes: int(process.env.SCAN_MAX_BODY_BYTES, 512 * 1024, { min: 4096 }),
    /** Total wall-clock budget for one scan. */
    maxDurationMs: int(process.env.SCAN_MAX_DURATION_MS, 120_000, { min: 5_000 }),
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
