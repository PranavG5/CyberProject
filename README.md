# Sentinel

A passive web application security scanner for authorized security assessments.

Sentinel checks a website for the misconfigurations that show up from the
outside — missing security headers, weak TLS, leaky cookies, exposed files,
open directory listings — and explains each finding in plain language with a
concrete fix. It is built for developers who need to audit their own sites
without first becoming security specialists.

```
npm start          # web UI on http://127.0.0.1:3000
npm test           # 52 tests, no network required
node bin/sentinel.js example.com --i-am-authorized
```

No dependencies. Node 20 or newer. Nothing to install.

---

## Authorized use only — read this first

**Scan only systems you own, or for which you hold explicit written permission
to test.** Verbal permission is not enough. Get it in writing and keep it.

Unauthorized scanning may be a criminal offence. Depending on where you and the
target are located it can violate the US Computer Fraud and Abuse Act, the UK
Computer Misuse Act, the EU NIS2 directive, or equivalent local law. "I was only
looking" has not historically been a successful defence — the request logs on
the other end do not distinguish curiosity from reconnaissance.

Sentinel enforces this as a precondition rather than a suggestion:

- The web UI keeps the scan button disabled until you tick the authorization box.
- The API rejects any request without `authorized: true` (HTTP 403).
- The CLI refuses to run without the verbose `--i-am-authorized` flag. There is
  no short form and no default.

These gates exist to make the decision explicit and deliberate. They are not a
legal shield, and ticking a box does not create authorization you do not have.

---

## What Sentinel does and does not do

**It does:** fetch pages the way a browser would, read the response headers and
HTML, open a TLS handshake to see which protocol versions the server accepts,
request a short list of well-known paths, and read public DNS records.

**It does not:** exploit anything, inject payloads, brute force credentials or
paths, attempt authentication bypass, enumerate users, run a denial-of-service,
or try to evade detection. Every request it makes is one a normal crawler could
make, it identifies itself honestly in the `User-Agent`, and it is rate limited.

**What it cannot see:** authentication and session logic, access control,
injection flaws, business logic, and anything behind a login. A passive external
scan is one input to a security assessment, not the whole of one. Pair it with
authenticated testing, dependency scanning, and code review — the
[OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
covers the methodology.

**A clean report does not mean the site is secure.** It means these particular
externally observable checks did not fire.

---

## Getting started

Requires Node.js 20+. There is nothing to install — Sentinel has no runtime
dependencies.

```bash
git clone <this repository>
cd CyberProject
npm start
```

Then open <http://127.0.0.1:3000>, enter a URL, tick the authorization box, and
start the scan. Progress streams live and the report appears when it finishes.

### Command line

```bash
# Basic scan
node bin/sentinel.js example.com --i-am-authorized

# Fail a CI build on anything high or above
node bin/sentinel.js https://staging.example.com --i-am-authorized --fail-on high

# Write a Markdown report for a ticket
node bin/sentinel.js example.com --i-am-authorized --format markdown --out report.md

# Run a subset of checks
node bin/sentinel.js example.com --i-am-authorized --checks security-headers,tls

node bin/sentinel.js --list-checks
node bin/sentinel.js --help
```

Exit codes: `0` success, `1` scan failed or `--fail-on` threshold breached,
`2` usage error or authorization not confirmed.

### HTTP API

```bash
# Blocking scan, full JSON report
curl -X POST http://127.0.0.1:3000/api/scan \
  -H 'content-type: application/json' \
  -d '{"url":"example.com","authorized":true}'

# Live progress as server-sent events
curl -N 'http://127.0.0.1:3000/api/scan/stream?url=example.com&authorized=true'
```

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/health` | GET | Liveness probe |
| `/api/checks` | GET | List available checks |
| `/api/scan` | POST | Run a scan, return the report (`format: "markdown"` optional) |
| `/api/scan/stream` | GET | Run a scan, stream progress as SSE |
| `/api/report/markdown` | POST | Render a completed report as Markdown |

---

## What gets checked

| Check | Looks for |
| --- | --- |
| `security-headers` | CSP (including `unsafe-inline`, wildcards, missing `base-uri`), HSTS, clickjacking protection, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP, deprecated `X-Xss-Protection` |
| `tls` | Certificate expiry and validity, hostname mismatch, self-signed and broken chains, weak keys and SHA-1 signatures, TLS 1.0/1.1 acceptance, weak cipher suites, HTTP-to-HTTPS redirection |
| `cookies` | `Secure`, `HttpOnly`, `SameSite`, `__Secure-`/`__Host-` prefix rules, overly broad `Domain` scope. Session cookies are graded more severely than preference cookies |
| `content-security` | Active and passive mixed content, third-party scripts without Subresource Integrity, forms posting over HTTP, password fields served over HTTP, `target="_blank"` without `rel="noopener"` |
| `cors` | Origin reflection, wildcard with credentials, `null` origin acceptance |
| `information-disclosure` | Version banners, stack traces and framework debug pages, filesystem paths, internal IP addresses, risky HTML comments, source maps |
| `exposed-files` | `.env`, `.git`, `.aws/credentials`, `.ssh/id_rsa`, `.htpasswd`, database dumps, `phpinfo.php`, Apache `server-status`, Spring Actuator `/env`, `web.config`, `trace.axd`, and others. Also reports a missing `security.txt` and sensitive paths named in `robots.txt` |
| `directory-listing` | Browsable file indexes on common directories, with higher severity when the listing contains backups or exports |
| `dns-email` | SPF, DMARC, and CAA records — the controls that stop your domain being spoofed in phishing email |

### Severity and scoring

Findings are rated Critical, High, Medium, Low, or Informational. The score
starts at 100 and subtracts a weight per finding, with repeats of the same
severity discounted so that ten missing headers do not read as
catastrophically as one exposed credential file. Informational findings never
move the score.

Each finding also carries a **confidence** level. Passive checks genuinely
cannot confirm everything from the outside, and saying so is more useful than
pretending every result is certain. Treat Low confidence findings as "look at
this", not "fix this".

### About false positives

They happen, and the report says so. Common causes:

- A WAF or CDN answers differently than your origin does.
- A single-page application returns HTTP 200 for every path. Sentinel detects
  this and calibrates against it, but detection is not perfect.
- A header is set by a proxy layer the scan cannot see from outside.
- A configuration is deliberate and correct for your context — a wildcard CORS
  policy on genuinely public data, for example.

Verify each finding against your own configuration before acting on it.

---

## Safety design

A scanner that fetches arbitrary user-supplied URLs is, by construction, a
server-side request forgery primitive. Sentinel is built on the assumption that
someone will eventually point it somewhere it should not go.

**Address filtering.** Loopback, RFC1918 private ranges, link-local (including
the `169.254.169.254` cloud metadata endpoint), carrier-grade NAT, multicast,
and reserved space are all refused, for IPv4 and IPv6 alike. The IPv4-mapped
(`::ffff:127.0.0.1`), 6to4-embedded (`2002:7f00:1::`), and deprecated
IPv4-compatible (`::1.2.3.4`) encodings are unwrapped and judged on the address
inside, because each has historically slipped past naive allowlists. Internal
hostnames — `localhost`, `*.internal`, `*.local`, `metadata.google.internal` —
are refused by name.

**Validation happens at connect time.** The check runs inside a custom DNS
lookup hook, so the address validated is the exact address the socket connects
to. Validating the hostname up front and letting Node resolve it again would
leave a DNS-rebinding window open. If a name resolves to both a public and a
private address, the connection fails closed rather than picking the safe one.
IP literals are checked separately, because Node skips the lookup hook entirely
when the host is already an address.

**Redirects are re-validated per hop.** A permitted public host that redirects
to `http://169.254.169.254/` is caught at the redirect, not after it.

**Bounded work.** Each scan is capped on three axes simultaneously: total
requests (80 by default), wall-clock duration (120s), and per-request timeout
(10s). Requests are concurrency-limited and spaced apart. Response bodies are
truncated. The failure mode that matters is not a slow scan, it is a scan that
keeps hammering someone's server.

**The server itself.** Binds to `127.0.0.1` by default. Rejects cross-origin API
requests, so a malicious page in your browser cannot drive the scanner behind
your back. Rate limits scans per client. Serves its own UI under a strict CSP —
it seemed only fair to hold the tool to the standard it measures.

**The report renderer.** Finding evidence contains text copied verbatim out of
the scanned site's responses, which is attacker-influenced content. The UI
builds every node with `createElement` and `textContent`; there is no
`innerHTML` anywhere in the frontend. Credential-shaped strings in evidence are
redacted before they reach the report.

---

## Configuration

Copy `.env.example` and set what you need, or pass the variables inline.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `3000` | Web UI / API port |
| `HOST` | `127.0.0.1` | Bind address |
| `ALLOW_PRIVATE_TARGETS` | `false` | Permit private and loopback targets |
| `SCAN_CONCURRENCY` | `4` | Max simultaneous requests to a target |
| `SCAN_REQUEST_DELAY_MS` | `150` | Minimum gap between requests |
| `SCAN_TIMEOUT_MS` | `10000` | Per-request timeout |
| `SCAN_MAX_REQUESTS` | `80` | Hard cap on requests per scan |
| `SCAN_MAX_DURATION_MS` | `120000` | Wall-clock budget per scan |
| `SCAN_USER_AGENT` | identifies Sentinel | Sent on every request |

> `ALLOW_PRIVATE_TARGETS=true` disables the SSRF protections described above.
> Only enable it on an isolated lab network you control, and never on a host
> reachable by anyone else.

Sentinel identifies itself honestly in the `User-Agent` on every request.
Disguising a scanner as a browser makes life harder for the people running the
target, and scanning in good faith means being identifiable.

---

## Project layout

```
server/
  index.js            HTTP server: static UI, JSON API, SSE stream
  scanner.js          Orchestrator; emits scan progress as an async generator
  config.js           Environment-driven configuration
  lib/
    ssrf-guard.js     Address and hostname classification
    http-client.js    Hardened fetch: guarded DNS, per-hop redirect checks
    rate-limiter.js   Concurrency queue and per-scan request budget
    target.js         URL parsing and normalization
    findings.js       Finding model, severity taxonomy, scoring, references
    parse.js          Header and HTML parsing helpers
    report.js         Markdown and text renderers
  checks/             One module per check, each exporting { id, title, run }
public/               Zero-build frontend (vanilla ES modules)
bin/sentinel.js       CLI
test/                 node:test suite, fully offline
```

### Adding a check

Create a module in `server/checks/` exporting a default object with `id`,
`title`, `description`, and `async run(ctx)`, then register it in
`server/checks/index.js`. `ctx` gives you the baseline response, the parsed
target, and the shared request queue and budget — always fetch through
`fetchUrl`/`tryFetch` from `lib/http-client.js` so your requests are counted and
address-checked like everything else.

Every finding must carry an `impact` written for a non-specialist, a
`remediation` someone can act on without further research, and at least one
reference. A finding that cannot supply those is not worth reporting.

---

## Further reading

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [Mozilla Web Security Guidelines](https://infosec.mozilla.org/guidelines/web_security)
- [Mozilla SSL Configuration Generator](https://ssl-config.mozilla.org/)
- [MDN HTTP headers reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers)

## License

MIT — see [LICENSE](LICENSE).

Provided for defensive and educational use. The authors accept no liability for
misuse. You are responsible for ensuring you have authorization to test any
system you point this tool at.
