/** Findings model, scoring, and report rendering tests. */

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createFinding,
  scoreFindings,
  sortFindings,
  countBySeverity,
  exploitationFor,
  REF,
} from '../server/lib/findings.js';
import { toMarkdown } from '../server/lib/report.js';

const finding = (severity, title = 'Example finding') =>
  createFinding({
    check: 'test',
    title,
    severity,
    impact: 'Impact text.',
    remediation: 'Remediation text.',
    references: [REF.owaspTop10],
  });

test('an unknown severity is rejected rather than silently accepted', () => {
  assert.throws(() =>
    createFinding({ check: 't', title: 'x', severity: 'catastrophic', impact: 'i', remediation: 'r' }),
  );
});

test('a clean scan scores 100 and grades A+', () => {
  assert.deepEqual(scoreFindings([]), { score: 100, grade: 'A+', counts: countBySeverity([]) });
});

test('informational findings never reduce the score', () => {
  assert.equal(scoreFindings([finding('info'), finding('info'), finding('info')]).score, 100);
});

test('severity drives the score downward', () => {
  const low = scoreFindings([finding('low')]).score;
  const medium = scoreFindings([finding('medium')]).score;
  const high = scoreFindings([finding('high')]).score;
  const critical = scoreFindings([finding('critical')]).score;
  assert.ok(critical < high && high < medium && medium < low && low < 100);
});

test('repeated findings of one severity have diminishing cost', () => {
  const one = 100 - scoreFindings([finding('medium')]).score;
  const two = 100 - scoreFindings([finding('medium'), finding('medium', 'Second')]).score;
  assert.ok(two > one, 'a second finding should still cost something');
  assert.ok(two < one * 2, 'but less than the first');
});

test('the score is clamped to zero', () => {
  const many = Array.from({ length: 40 }, (_, i) => finding('critical', `Finding ${i}`));
  const result = scoreFindings(many);
  assert.equal(result.score, 0);
  assert.equal(result.grade, 'F');
});

test('findings sort by severity then confidence', () => {
  const unsorted = [finding('low'), finding('critical'), finding('info'), finding('high')];
  assert.deepEqual(
    sortFindings(unsorted).map((f) => f.severity),
    ['critical', 'high', 'low', 'info'],
  );
});

test('evidence is truncated so a huge body cannot bloat the report', () => {
  const created = createFinding({
    check: 't',
    title: 'x',
    severity: 'low',
    impact: 'i',
    remediation: 'r',
    evidence: 'A'.repeat(5000),
  });
  assert.ok(created.evidence.length < 1000);
  assert.ok(created.evidence.endsWith('(truncated)'));
});

test('a finding inherits the per-check attacker-exploitation narrative', () => {
  const created = createFinding({
    check: 'active-injection',
    title: 'SQL injection',
    severity: 'high',
    impact: 'i',
    remediation: 'r',
  });
  assert.equal(typeof created.exploitation, 'string');
  assert.ok(/sqlmap|inject/i.test(created.exploitation));
  assert.equal(created.exploitation, exploitationFor('active-injection'));
});

test('an explicit exploitation string overrides the per-check default', () => {
  const created = createFinding({
    check: 'active-injection',
    title: 'x',
    severity: 'high',
    impact: 'i',
    remediation: 'r',
    exploitation: 'A very specific attacker story.',
  });
  assert.equal(created.exploitation, 'A very specific attacker story.');
});

test('a check with no known exploitation narrative yields null, not a crash', () => {
  const created = createFinding({
    check: 'summary',
    title: 'No issues detected',
    severity: 'info',
    impact: 'i',
    remediation: 'r',
  });
  assert.equal(created.exploitation, null);
  assert.equal(exploitationFor('summary'), null);
});

test('markdown renders the "How attackers exploit this" section when present', () => {
  const findings = sortFindings([
    createFinding({
      check: 'active-content-discovery',
      title: 'Exposed admin console',
      severity: 'high',
      impact: 'i',
      remediation: 'r',
    }),
  ]);
  const report = {
    target: { url: 'https://x.test/', hostname: 'x.test', finalUrl: 'https://x.test/' },
    summary: { ...scoreFindings(findings), total: findings.length, actionable: 1 },
    findings,
    checks: [],
    meta: {
      scanner: 'Sentinel Scanner',
      version: '1.0.0',
      startedAt: '2026-01-01T00:00:00.000Z',
      durationMs: 100,
      requestsIssued: 3,
      disclaimer: 'Active assessment.',
    },
  };
  const markdown = toMarkdown(report);
  assert.ok(markdown.includes('**How attackers exploit this**'));
  assert.ok(/forced browsing|gobuster|wordlist/i.test(markdown));
});

test('markdown rendering includes the findings and the disclaimer', () => {
  const findings = sortFindings([finding('critical', 'Exposed .env'), finding('low', 'Missing header')]);
  const report = {
    target: { url: 'https://x.test/', hostname: 'x.test', finalUrl: 'https://x.test/' },
    summary: { ...scoreFindings(findings), total: findings.length, actionable: 2 },
    findings,
    checks: [],
    meta: {
      scanner: 'Sentinel Scanner',
      version: '1.0.0',
      startedAt: '2026-01-01T00:00:00.000Z',
      durationMs: 4200,
      requestsIssued: 12,
      disclaimer: 'Passive assessment only.',
    },
  };

  const markdown = toMarkdown(report);
  assert.ok(markdown.includes('# Security scan report: x.test'));
  assert.ok(markdown.includes('Exposed .env'));
  assert.ok(markdown.includes('Missing header'));
  assert.ok(markdown.includes('Passive assessment only.'));
  assert.ok(markdown.includes('https://owasp.org/www-project-top-ten/'));
  assert.ok(markdown.includes('| Critical | 1 |'));
});
