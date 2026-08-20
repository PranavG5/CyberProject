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

const USAGE = `
  Sentinel - passive web application security scanner

  USAGE
    sentinel <url> --i-am-authorized [options]

  REQUIRED
    --i-am-authorized     Confirm you own the target or hold explicit written
                          permission to test it. The scan will not run without it.

  OPTIONS
    --format <fmt>        text (default) | json | markdown
    --out <file>          Write the report to a file instead of stdout
    --checks <a,b,c>      Run only these checks (default: all)
    --fail-on <severity>  Exit 1 if any finding is at or above this severity
                          (critical | high | medium | low | info)
    --quiet               Suppress progress output
    --list-checks         Print the available checks and exit
    --help                Show this message

  EXAMPLES
    sentinel example.com --i-am-authorized
    sentinel https://staging.example.com --i-am-authorized --fail-on high
    sentinel example.com --i-am-authorized --format markdown --out report.md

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
      case '--quiet':
      case '-q':
        args.quiet = true;
        break;
      case '--list-checks':
        args.listChecks = true;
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

  if (args.help || (!args._.length && !args.listChecks)) {
    process.stdout.write(USAGE);
    process.exit(args.help ? 0 : 2);
  }

  if (args.listChecks) {
    for (const check of CHECKS) {
      process.stdout.write(`  ${check.id.padEnd(24)} ${check.description}\n`);
    }
    process.exit(0);
  }

  if (!args.authorized) {
    process.stderr.write(
      '\n  Refusing to scan: authorization not confirmed.\n\n' +
        '  Pass --i-am-authorized to confirm you own the target system or hold\n' +
        '  explicit written permission from its owner to test it.\n\n' +
        '  Unauthorized scanning may be a criminal offence.\n\n',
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
      authorized: true,
      checks: args.checks,
    })) {
      switch (event.type) {
        case 'scan:start':
          log(`\n  Scanning ${event.target} (${event.checks.length} checks)\n\n`);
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

main();
