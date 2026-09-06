#!/usr/bin/env node
/**
 * Sentinel command-line interface.
 *
 * Useful in CI: run the scan against a staging deployment and fail the build if
 * anything at or above a chosen severity appears. The --i-am-authorized flag is
 * the CLI equivalent of the checkbox in the web UI and is deliberately verbose;
 * there is no short form and no default.
 */

import process from 'node:process';
import fs from 'node:fs/promises';

import { runScan } from '../server/scanner.js';
import { toMarkdown } from '../server/lib/report.js';
import { SEVERITY_ORDER } from '../server/lib/findings.js';
import { CHECKS } from '../server/checks/index.js';
import { detectTargets } from '../server/lib/detect.js';
import { parseTarget } from '../server/lib/target.js';
import config from '../server/config.js';

const USAGE = `
  Sentinel - passive web application security scanner

  USAGE
    sentinel                      Open the web UI in your browser
    sentinel <url>                Scan a site from the terminal

  Scanning your own machine (localhost, 127.0.0.1, a LAN address) needs no
  extra flags. Scanning anything else requires --i-am-authorized.

  OPTIONS
    --i-am-authorized     Confirm you own the target or hold explicit written
                          permission to test it. Required for public targets.
    --active              Intrusive testing: injection, traversal, redirect and
                          header probes, plus path brute forcing (content
                          discovery) and a bounded login brute-force-protection
                          test — not just passive checks. Non-destructive, but
                          attack-shaped. Only against systems you are authorized
                          to test.
    --format <fmt>        text (default) | json | markdown
    --out <file>          Write the report to a file instead of stdout
    --checks <a,b,c>      Run only these checks (default: all)
    --fail-on <severity>  Exit 1 if any finding is at or above this severity
                          (critical | high | medium | low | info)
    --detect              List dev servers and project URLs found locally
    --port <n>            Port for the web UI (default 3000)
    --no-open             Do not open a browser when starting the UI
    --quiet               Suppress progress output
    --list-checks         Print the available checks and exit
    --help                Show this message

  EXAMPLES
    npx sentinel-scanner                              open the UI
    npx sentinel-scanner localhost:3000               scan your dev server
    npx sentinel-scanner example.com --i-am-authorized
    npx sentinel-scanner example.com --i-am-authorized --fail-on high
    npx sentinel-scanner example.com --i-am-authorized --format markdown --out report.md

  LEGAL
    Scan only systems you own or are explicitly authorized in writing to test.
    Unauthorized scanning may violate the Computer Fraud and Abuse Act (US), the
    Computer Misuse Act (UK), or equivalent laws where you or the target reside.
`;

function parseArgs(argv) {
  const args = { _: [], format: 'text', quiet: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    switch (arg) {
      case '--help':
      case '-h':
        args.help = true;
        break;
      case '--i-am-authorized':
        args.authorized = true;
        break;
      case '--active':
        args.active = true;
        break;
      case '--quiet':
      case '-q':
        args.quiet = true;
        break;
      case '--list-checks':
        args.listChecks = true;
        break;
      case '--detect':
        args.detect = true;
        break;
      case '--no-open':
        args.noOpen = true;
        break;
      case '--port':
        args.port = argv[++i];
        break;
      case '--ui':
        args.ui = true;
        break;
      case '--format':
        args.format = argv[++i];
        break;
      case '--out':
        args.out = argv[++i];
        break;
      case '--checks':
        args.checks = (argv[++i] || '').split(',').filter(Boolean);
        break;
      case '--fail-on':
        args.failOn = argv[++i];
        break;
      default:
        if (arg.startsWith('-')) {
          throw new Error(`Unknown option "${arg}". Run with --help for usage.`);
        }
        args._.push(arg);
    }
  }
  return args;
}

const COLOR = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code, text) => (COLOR ? `\u001b[${code}m${text}\u001b[0m` : text);
const SEVERITY_STYLE = {
  critical: (t) => paint('1;31', t),
  high: (t) => paint('31', t),
  medium: (t) => paint('33', t),
  low: (t) => paint('34', t),
  info: (t) => paint('90', t),
};

function renderText(report) {
  const lines = [];
  const { summary, target, meta, findings } = report;

  lines.push('');
  lines.push(paint('1', `  ${target.finalUrl || target.url}`));
  lines.push(
    `  Grade ${paint('1', summary.grade)} (${summary.score}/100) - ` +
      `${summary.total} finding${summary.total === 1 ? '' : 's'} - ` +
      `${meta.requestsIssued} requests - ${(meta.durationMs / 1000).toFixed(1)}s`,
  );
  lines.push('');

  const counts = SEVERITY_ORDER.filter((key) => summary.counts[key] > 0)
    .map((key) => SEVERITY_STYLE[key](`${summary.counts[key]} ${key}`))
    .join('  ');
  if (counts) lines.push(`  ${counts}`);
  lines.push('');

  let lastSeverity = null;
  for (const finding of findings) {
    if (finding.severity !== lastSeverity) {
      lastSeverity = finding.severity;
      lines.push(SEVERITY_STYLE[finding.severity](`  ${finding.severity.toUpperCase()}`));
    }
    lines.push(`    - ${finding.title}`);
    if (finding.target) lines.push(paint('90', `      ${finding.target}`));
  }

  lines.push('');
  lines.push(paint('90', `  ${meta.disclaimer}`));
  lines.push('');
  return lines.join('\n');
}

async function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exit(2);
  }

  if (args.help) {
    process.stdout.write(USAGE);
    process.exit(0);
  }

  if (args.listChecks) {
    for (const check of CHECKS) {
      process.stdout.write(`  ${check.id.padEnd(24)} ${check.description}\n`);
    }
    process.exit(0);
  }

  if (args.detect) {
    const targets = await detectTargets();
    if (!targets.length) {
      process.stdout.write('\n  No dev servers or project URLs found.\n\n');
      process.exit(0);
    }
    process.stdout.write('\n  Found:\n\n');
    for (const target of targets) {
      process.stdout.write(`    ${target.url.padEnd(28)} ${paint('90', target.hint)}\n`);
    }
    process.stdout.write(`\n  Scan one with:  sentinel ${targets[0].url}\n\n`);
    process.exit(0);
  }

  // No target given: open the UI. This is the lowest-friction entry point and
  // what a bare `npx sentinel-scanner` should do.
  if (!args._.length || args.ui) {
    return startUi(args);
  }

  // Scanning your own machine needs no authorization flag; see the note in
  // scanner.js. Anything else does, and the message says exactly what to type.
  let targetIsLocal = false;
  try {
    targetIsLocal =
      parseTarget(args._[0], { allowPrivate: config.allowPrivateTargets }).isLocal &&
      config.allowPrivateTargets;
  } catch {
    targetIsLocal = false;
  }

  if (!args.authorized && !targetIsLocal) {
    process.stderr.write(
      '\n  Refusing to scan: authorization not confirmed.\n\n' +
        `      sentinel ${args._[0]} --i-am-authorized\n\n` +
        '  That flag confirms you own the target system or hold explicit written\n' +
        '  permission from its owner to test it. Unauthorized scanning may be a\n' +
        '  criminal offence.\n\n' +
        '  Scanning your own machine (localhost, 127.0.0.1) never needs the flag.\n\n',
    );
    process.exit(2);
  }

  const log = (text) => {
    if (!args.quiet) process.stderr.write(text);
  };

  let report = null;
  try {
    for await (const event of runScan({
      url: args._[0],
      authorized: Boolean(args.authorized),
      checks: args.checks,
      active: Boolean(args.active),
    })) {
      switch (event.type) {
        case 'scan:start':
          log(
            `\n  Scanning ${event.target} (${event.checks.length} checks` +
              `${event.active ? ', ' + paint('33', 'ACTIVE / intrusive') : ''})\n\n`,
          );
          break;
        case 'scan:discovery':
          log(`  ${paint('90', event.message)}\n`);
          break;
        case 'check:done':
          log(
            `  ${paint('32', 'ok')} ${event.title.padEnd(34)} ` +
              `${event.count ? `${event.count} finding${event.count === 1 ? '' : 's'}` : paint('90', 'clear')}\n`,
          );
          break;
        case 'check:error':
          log(`  ${paint('31', 'xx')} ${event.title.padEnd(34)} ${event.message}\n`);
          break;
        case 'scan:limit':
          log(`  ${paint('33', '!!')} ${event.message}\n`);
          break;
        case 'scan:complete':
          report = event.report;
          break;
        default:
          break;
      }
    }
  } catch (error) {
    process.stderr.write(`\n  Scan failed: ${error.message}\n\n`);
    process.exit(1);
  }

  if (!report) {
    process.stderr.write('\n  Scan produced no report.\n\n');
    process.exit(1);
  }

  let output;
  if (args.format === 'json') output = `${JSON.stringify(report, null, 2)}\n`;
  else if (args.format === 'markdown') output = toMarkdown(report);
  else output = renderText(report);

  if (args.out) {
    await fs.writeFile(args.out, output, 'utf8');
    log(`\n  Report written to ${args.out}\n\n`);
  } else {
    process.stdout.write(output);
  }

  if (args.failOn) {
    const threshold = SEVERITY_ORDER.indexOf(args.failOn);
    if (threshold === -1) {
      process.stderr.write(`  Unknown severity "${args.failOn}" for --fail-on.\n`);
      process.exit(2);
    }
    const breached = report.findings.filter(
      (finding) => SEVERITY_ORDER.indexOf(finding.severity) <= threshold,
    );
    if (breached.length) {
      process.stderr.write(
        `\n  Failing: ${breached.length} finding(s) at or above "${args.failOn}".\n\n`,
      );
      process.exit(1);
    }
  }

  process.exit(0);
}

/** Boot the web UI in a child process and open a browser at it. */
async function startUi(args) {
  const { spawn } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  const path = await import('node:path');

  const serverPath = path.join(
    path.dirname(fileURLToPath(import.meta.url)),
    '..',
    'server',
    'index.js',
  );

  const detected = await detectTargets();
  if (detected.length) {
    process.stdout.write(`\n  Found ${detected.length} local target(s):\n`);
    for (const target of detected) {
      process.stdout.write(`    ${target.url.padEnd(28)} ${paint('90', target.hint)}\n`);
    }
  }

  const child = spawn(process.execPath, [serverPath], {
    stdio: 'inherit',
    env: {
      ...process.env,
      ...(args.port ? { PORT: String(args.port) } : {}),
      SENTINEL_OPEN: args.noOpen ? '0' : '1',
    },
  });

  child.on('exit', (code) => process.exit(code ?? 0));
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.on(signal, () => child.kill(signal));
  }
}

main();
