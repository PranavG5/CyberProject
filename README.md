# Sentinel

A web application security scanner for authorized security assessments — passive by default, with opt-in active (intrusive) testing.

Sentinel checks a website for the misconfigurations that show up from the
outside — missing security headers, weak TLS, leaky cookies, exposed files,
open directory listings — and explains each finding in plain language with a
concrete fix. It is built for developers who need to audit their own sites
without first becoming security specialists.

```bash
npx sentinel-scanner                    # opens the UI, finds your dev server
npx sentinel-scanner localhost:3000     # scan it straight from the terminal
```

No install, no config, no dependencies. Node 20 or newer.

Scanning your own machine needs nothing else — no flags, no checkbox. You
cannot lack permission to test a server running on your own laptop, so Sentinel
does not ask. Scanning anything else requires you to say you are allowed to.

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

**By default it does not:** exploit anything, inject payloads, brute force paths
or credentials, attempt authentication bypass, run a denial-of-service, or try
to evade detection. Every passive request is one a normal crawler could make, it
identifies itself honestly in the `User-Agent`, and it is rate limited. Active
mode (opt-in, described below) goes further — injection probes, path brute
forcing, and a bounded login brute-force-protection test — but stays
non-destructive: it detects weaknesses, it does not weaponize them.

**What it cannot see:** authentication and session logic, access control,
injection flaws, business logic, and anything behind a login. A passive external
scan is one input to a security assessment, not the whole of one. Pair it with
authenticated testing, dependency scanning, and code review — the
[OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
covers the methodology.

**A clean report does not mean the site is secure.** It means these particular
externally observable checks did not fire.

---

## Ways to run it

Pick whichever fits. They all use the same engine.

### 1. No install — `npx`

```bash
npx sentinel-scanner                              # UI, with your dev server pre-detected
npx sentinel-scanner localhost:3000               # scan a local dev server
npx sentinel-scanner example.com --i-am-authorized
```

Not published to npm yet? Run it straight from the repository:

```bash
npx github:PranavG5/CyberProject localhost:3000
```

### 2. Cloned repository

```bash
git clone https://github.com/PranavG5/CyberProject.git
cd CyberProject
npm start          # UI on http://127.0.0.1:3000
npm test           # 107 tests, no network required
```

### 3. Continuous checking in GitHub Actions

Catches the regressions that matter most — a certificate about to lapse, a
header dropped in a refactor, a `.env` that made it into a build.

```yaml
- uses: PranavG5/CyberProject@main
  with:
    url: https://example.com
    fail-on: critical      # tighten to 'high' once the backlog is clear
```

The report lands in the job summary and the grade is available as
`steps.<id>.outputs.grade`. A complete workflow is in
[`examples/security-scan.yml`](examples/security-scan.yml).

### 4. Docker

```bash
docker build -t sentinel .
docker run --rm sentinel example.com --i-am-authorized
```

### 5. Terminal, in more detail

```bash
sentinel --detect                                  # what is running locally
sentinel localhost:5173                            # scan a dev server
sentinel https://staging.example.com --i-am-authorized --fail-on high
sentinel example.com --i-am-authorized --format markdown --out report.md
sentinel example.com --i-am-authorized --checks security-headers,tls
sentinel --help
```

Exit codes: `0` success, `1` scan failed or `--fail-on` threshold breached,
`2` usage error or authorization not confirmed.

### 6. HTTP API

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
| `/api/health` | GET | Liveness probe and current mode |
| `/api/checks` | GET | List available checks |
| `/api/detect` | GET | Dev servers and project URLs found locally |
| `/api/scan` | POST | Run a scan, return the report (`format: "markdown"` optional) |
| `/api/scan/stream` | GET | Run a scan, stream progress as SSE |
| `/api/report/markdown` | POST | Render a completed report as Markdown |

---

## Deploying it as a hosted site

The repository is ready for Vercel: `public/` is served statically and
`api/[...path].js` runs the same router as the local server.

```bash
vercel deploy --prod          # or import the repo at vercel.com/new
```

### Continuous deployment

This repository is linked to Vercel through the Git integration, so deployments
are automatic: every push to the project's **production branch** ships a
production deployment, and every other branch gets its own preview URL. The
production branch is set in the Vercel project under **Settings → Git →
Production Branch**; point it at whichever branch you treat as live.

Deploying more of the application to the public internet does not loosen any of
the safety posture below — a hosted instance still refuses private targets,
still requires the authorization statement, and still keeps active (intrusive)
testing, including the content-discovery and brute-force-protection sweeps,
disabled unless the operator explicitly opts in.

A hosted instance behaves differently on purpose, and the difference is not
optional. Any process reachable from the internet is detected as hosted
(`VERCEL`, `NETLIFY`, `AWS_LAMBDA_FUNCTION_NAME`, and friends), which forces:

- private, loopback, and metadata targets refused, whatever `HOST` says;
- `ALLOW_PRIVATE_TARGETS` ignored — only the deliberately-named
  `ALLOW_PRIVATE_TARGETS_UNSAFE` can reopen it, for an isolated lab;
- authorization required for every scan;
- shorter scan budgets so a slow target returns a partial report rather than
  a function timeout.

That first point is the one that matters. Local mode is inferred from the bind
address, and a serverless platform sets none — so without the hosted check a
deployment would fall through to the `127.0.0.1` default, decide it was a
developer's laptop, and hand every visitor the ability to scan private address
space and the platform's own instance metadata endpoint.

### Nothing to configure

A hosted instance needs no environment variables. Private targets are refused
automatically and scan budgets shrink to fit the platform's function timeout.

Set `SENTINEL_SECRET` only if you turn on `REQUIRE_VERIFICATION` (see below).

---

## Trust model on a shared instance

A hosted instance takes the authorization checkbox at its word. There is no
ownership check, by choice: the confirmation is the control.

That makes the wording matter. Someone ticking the box is asserting they own
the target or hold written permission to test it, and the UI says exactly that
rather than burying it in a link.

What still applies on a hosted instance, regardless:

- **Private and internal targets are refused.** Loopback, RFC1918, link-local
  and cloud metadata are unreachable no matter what anyone confirms. This is
  the protection that stops the scanner being a pivot into the network it runs
  on, and it is not subject to the honor system.
- **Every scan request is logged** — timestamp, target, requesting address, and
  user agent, as one JSON line to stdout. On Vercel that lands in the runtime
  logs. It costs nothing and it is the difference between being able to answer
  an abuse report and not.
- **Authorization is still required.** A request without it is refused with a
  403; the checkbox is not decorative.

### If that stops being enough

Domain verification is built, tested, and one environment variable away. Set
`REQUIRE_VERIFICATION=true` together with a `SENTINEL_SECRET`
(`openssl rand -hex 32`) and the instance starts requiring proof of control
before it will scan a domain:

| Method | What the user publishes |
| --- | --- |
| DNS | `TXT` at `_sentinel.example.com` with value `sentinel-verify=<token>` |
| File | `/.well-known/sentinel-verify.txt` containing `<token>` |

DNS is checked first — it cannot be satisfied by someone who merely has write
access to a path on shared hosting. Both are accepted at the registrable
domain, so proving `example.com` once covers every subdomain.

It needs no database, which is what makes it practical on serverless. Challenge
tokens are `HMAC(secret, domain)`, so they are stable across cold starts and
unguessable without the secret — a record published on Monday still matches on
Friday with nothing written down. Completed verifications live in a signed
cookie in the user's own browser, expiring after 30 days; tampering with either
the payload or the signature invalidates it.

Worth turning on if an instance ever starts attracting traffic aimed at other
people's sites.

### What is still not solved

**Rate limiting.** The built-in limiter is per-process memory, which on
serverless means roughly no limit at all — every cold start is a fresh counter.
The scan log will show you if this becomes a problem; a shared store is the
answer when it does.

---

## Local mode

When Sentinel is bound to a loopback address — which is the default, and what
every command above does — it runs in **local mode**:

- `localhost`, `127.0.0.1`, and LAN addresses are valid targets.
- A bare host defaults to `http://`, because dev servers rarely have TLS.
- No authorization statement is required for those targets.
- Findings stay relevant: plain HTTP on localhost is reported as expected
  rather than critical, and email DNS records are skipped entirely.

Bind to anything else and all of that reverses: private targets are refused and
every scan needs explicit authorization. That switch is the honest one. The SSRF
protections exist to stop a *shared* scanner reaching networks its users cannot
otherwise reach; on your own laptop there is no boundary to cross, and making
you tick a box to scan your own dev server would only teach you to tick boxes
without reading them.

Override in either direction with `ALLOW_PRIVATE_TARGETS`.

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

### Active (intrusive) testing

Everything above is passive: it reads what the target already returns. Active
mode goes further and sends crafted input to see how the application handles it.
It is opt-in per scan (`--active`, or the toggle in the UI) and never the
default, because it is traffic the target will log as attack-shaped.

| Active check | What it probes for |
| --- | --- |
| Injection | Reflected XSS (unescaped reflection), error-based SQL injection, server-side template injection |
| Path traversal / LFI | Directory-traversal sequences that return system files |
| Open redirect | Parameters that send the browser to an attacker-chosen site |
| HTTP methods | TRACE (cross-site tracing) and advertised write methods (PUT/DELETE) |
| Header injection | Host-header injection and CRLF response-header injection |
| Content discovery | Brute forces (forced browsing) a wordlist of unlinked admin panels, database consoles, API/docs endpoints, source-control metadata, and downloadable backups |
| Brute-force protection | Sends a small burst of deliberately-invalid logins to a discovered login form to test for missing rate limiting, lockout, or CAPTCHA |

The probes are **detection-grade, not weaponized**: unique benign markers and
read-only input, compared against an untouched baseline so a site that echoes
input or always errors is not mistaken for a vulnerability. The content-discovery
sweep is plain GETs against a curated wordlist — the same forced browsing that
attackers' tools (gobuster, ffuf, dirbuster) automate — bounded by the request
budget and validated so a catch-all page is not read as a wall of hits. The
brute-force-protection check sends a small, capped burst of login attempts using
**random, non-existent usernames** purely to see whether the server ever
throttles; it never tries to guess a real password and cannot lock out a real
account. Nothing here writes data, cracks credentials, or sends load meant to
degrade the target. Write methods are reported from the server's own `Allow`
header, never by sending a PUT or DELETE.

```bash
sentinel localhost:3000 --active            # your own dev server, no permission needed
sentinel example.com --i-am-authorized --active
```

**On a public instance active testing is gated separately from passive.** Reading
a stranger's headers on the honor system is one thing; firing injection payloads
at their site, from your address, on nothing but a checkbox, is another. So a
hosted instance runs active checks only against domains the caller has
**verified** they control — unless the operator sets `ALLOW_ACTIVE_UNVERIFIED=true`
to accept that risk for everyone. Locally and via the CLI it is unrestricted.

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

Every finding also carries a **How attackers exploit this** explanation — the
concrete technique that turns the weakness into a real compromise (a missing
`HttpOnly` becomes a stolen session; an exposed backup becomes a downloaded
database; an unthrottled login becomes credential stuffing). It is written for a
defender deciding how urgently to act, and it appears in the web report, the
Markdown export, and the JSON. The point is that a report should read as a
lesson in the attack, not just a checklist item.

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

**The server itself.** Binds to `127.0.0.1` by default. Rejects any API request
that is not same-origin, checking both `Origin` and `Sec-Fetch-Site` — the
second matters because a hostile page can point an `<img src>` at the scan
endpoint with no `Origin` header at all, and while it could not read the result
it could still make the scanner fire requests at your internal network. Rate
limits scans per client. Serves its own UI under a strict CSP —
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
| `SENTINEL_SECRET` | – | Signs verification challenges and grants. Only needed with `REQUIRE_VERIFICATION` |
| `REQUIRE_VERIFICATION` | `false` | Require proof of domain control before scanning. Needs `SENTINEL_SECRET` |
| `ALLOW_PRIVATE_TARGETS` | local mode | Permit private and loopback targets. Defaults on when bound to loopback, off otherwise. Ignored when hosted |
| `ALLOW_PRIVATE_TARGETS_UNSAFE` | `false` | The only way to reach private addresses from a hosted instance. Isolated labs only |
| `ALLOW_ACTIVE` | `true` (local) | Permit active testing on a self-hosted instance |
| `ALLOW_ACTIVE_UNVERIFIED` | `false` | Let a hosted instance run active checks for anyone, with no proof of control. Accept the risk knowingly |
| `SCAN_ACTIVE_MAX_REQUESTS` | 400 / 120 | Request budget for an active scan (local / hosted) |
| `SCAN_MAX_PROBE_PATHS` | 150 / 40 | Wordlist budget for the content-discovery (forced-browsing) sweep (local / hosted) |
| `SCAN_AUTH_BRUTE_ATTEMPTS` | 8 / 5 | Invalid login attempts used to test for missing brute-force protection (local / hosted) |
| `SCAN_CONCURRENCY` | `4` | Max simultaneous requests to a target |
| `SCAN_REQUEST_DELAY_MS` | `150` | Minimum gap between requests |
| `SCAN_TIMEOUT_MS` | `10000` | Per-request timeout |
| `SCAN_MAX_REQUESTS` | `80` | Hard cap on requests per scan |
| `SCAN_MAX_DURATION_MS` | `120000` | Wall-clock budget per scan |
| `SCAN_USER_AGENT` | identifies Sentinel | Sent on every request |

> Setting `ALLOW_PRIVATE_TARGETS=true` while bound to a non-loopback address
> disables the SSRF protections described above for everyone who can reach the
> port. Only do that on an isolated lab network you control.

Sentinel identifies itself honestly in the `User-Agent` on every request.
Disguising a scanner as a browser makes life harder for the people running the
target, and scanning in good faith means being identifiable.

---

## Project layout

```
server/
  app.js              Router shared by the local server and the serverless function
  index.js            Local entry point: binds a port, opens a browser
  scanner.js          Orchestrator; emits scan progress as an async generator
  config.js           Environment-driven configuration
  lib/
    ssrf-guard.js     Address and hostname classification
    http-client.js    Hardened fetch: guarded DNS, per-hop redirect checks
    rate-limiter.js   Concurrency queue and per-scan request budget
    target.js         URL parsing and normalization
    findings.js       Finding model, severity taxonomy, scoring, references
    detect.js         Finds local dev servers and project URLs
    verification.js   Stateless domain-ownership proofs and signed grants
    domain.js         Registrable-domain resolution
    parse.js          Header and HTML parsing helpers
    report.js         Markdown and text renderers
  checks/             Passive check modules, each exporting { id, title, run }
    active/           Active (intrusive) check modules, including the
                      content-discovery (forced-browsing) and login
                      brute-force-protection sweeps
  lib/inject.js       Injection-point discovery and the payload harness
public/               Zero-build frontend (vanilla ES modules)
bin/sentinel.js       CLI and UI launcher
api/[...path].js      Vercel serverless entry point
action.yml            GitHub Action (composite)
Dockerfile            Container entry point
examples/             Copy-paste CI workflow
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
reference. A finding that cannot supply those is not worth reporting. Each
finding also gets a **How attackers exploit this** narrative automatically from
the per-check map in `lib/findings.js` (`EXPLOITATION_BY_CHECK`); add an entry
there for a new check's `id`, or pass an `exploitation` string on an individual
finding to override the default with something more specific.

Active checks additionally set `active: true`, and only run in active mode. The
intrusive brute-force checks (`active/content-discovery.js`,
`active/auth-bruteforce.js`) show the pattern for staying detection-grade: bound
the work with `ctx.maxProbePaths` / `ctx.authBruteAttempts` and the request
budget, calibrate against a baseline so a catch-all page is not read as a hit,
and never send input that would damage the target or lock out a real user.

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
