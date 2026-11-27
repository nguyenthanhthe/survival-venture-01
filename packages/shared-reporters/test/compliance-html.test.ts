import { describe, expect, it } from 'vitest';
import {
  buildFrameworkCoverage,
  renderComplianceHtml,
  type AuditFinding,
  type ComplianceReceiptInput,
} from '../src/index.js';

function makeFinding(overrides: Partial<AuditFinding> = {}): AuditFinding {
  return {
    id: 'RT-AWS-001',
    tool: 'redactrail',
    severity: 'critical',
    category: 'secret',
    title: 'AWS Access Key Detected',
    message: 'AWS access key identifier found in log line.',
    file: 'incident.log',
    line: 8,
    column: 14,
    standards: ['NIST-800-53-SC-28', 'SOC2-CC6.1', 'GDPR-Art-32', 'ISO-27001-A8'],
    remediation: 'Revoke and rotate the IAM credential immediately.',
    maskedExcerpt: 'AKIA****MPLE',
    ...overrides,
  };
}

describe('@suite/reporters renderComplianceHtml', () => {
  it('emits self-contained strict-CSP Print-PDF HTML with zero scripts and zero external URLs', () => {
    const input: ComplianceReceiptInput = {
      tool: 'redactrail',
      generatedAt: '2026-11-27T16:15:00Z',
      files: [
        {
          name: 'incident.log',
          inputSha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          outputSha256: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
          findingCount: 2,
        },
      ],
      findings: [
        makeFinding({ severity: 'low', id: 'RT-INFO-1', line: 20 }),
        makeFinding({ severity: 'critical', id: 'RT-AWS-001', line: 8 }),
      ],
    };
    const originalOrder = input.findings.map((f) => f.id);

    const html = renderComplianceHtml(input);

    // Caller array is never mutated
    expect(input.findings.map((f) => f.id)).toEqual(originalOrder);

    expect(html.startsWith('<!DOCTYPE html>')).toBe(true);
    expect(html).toContain(
      'meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:; base-uri \'none\'; form-action \'none\';"',
    );
    expect(html).toContain('@media print');
    expect(html).not.toMatch(/<script\b/i);
    expect(html).not.toMatch(/https?:\/\//i);

    // SHA-256 digests and transform status
    expect(html).toContain('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
    expect(html).toContain('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
    expect(html).toContain('Sanitized / Modified');

    // Sorted critical before low
    expect(html.indexOf('RT-AWS-001')).toBeLessThan(html.indexOf('RT-INFO-1'));

    // Default RedacTrail frameworks present
    expect(html).toContain('NIST SP 800-53');
    expect(html).toContain('SOC 2 CC6.1');
    expect(html).toContain('GDPR Art. 32');
    expect(html).toContain('ISO/IEC 27001');

    // Optional PipeGuard cards omitted cleanly
    expect(html).not.toContain('Security Posture Score');
    expect(html).not.toContain('Estimated Monthly CI FinOps Impact');

    // Truthful disclaimer present
    expect(html).toContain('Zero-Egress &amp; Static Analysis Disclaimer');
    expect(html).toContain('do not constitute legal or regulatory certification');
  });

  it('renders PipeGuard postureScore, monthlyCostSummary, framework coverage, cross-tool activation, and custom standards', () => {
    const html = renderComplianceHtml({
      tool: 'pipeguard',
      generatedAt: '2026-11-27T16:15:00Z',
      files: [
        {
          name: '.github/workflows/ci.yml',
          inputSha256: '1111111111111111111111111111111111111111111111111111111111111111',
          outputSha256: '1111111111111111111111111111111111111111111111111111111111111111',
          findingCount: 2,
        },
      ],
      findings: [
        makeFinding({
          id: 'PG-GHA-001',
          tool: 'pipeguard',
          severity: 'high',
          standards: ['OWASP-CICD-4', 'NIST-800-53-IA-5', 'ORG-FINOPS-01'],
          fixable: true,
        }),
        makeFinding({
          id: 'PG-K8S-001',
          tool: 'pipeguard',
          severity: 'medium',
          standards: ['NSA-CISA-K8S-1', 'CIS-DOCKER-4.1'],
        }),
      ],
      postureScore: { score: 78, grade: 'C' },
      monthlyCostSummary: { currentUsd: 420, optimizedUsd: 168, savingsUsd: 252 },
    });

    expect(html).toContain('78 / 100');
    expect(html).toContain('Grade C');
    expect(html).toContain('$420.00');
    expect(html).toContain('$168.00');
    expect(html).toContain('$252.00');
    expect(html).toContain('$3,024.00');
    expect(html).toContain('60%');
    expect(html).toContain('Unchanged');
    expect(html).toContain('Auto-fixable');
    expect(html).toContain('OWASP CI/CD Top 10');
    expect(html).toContain('CIS Docker Benchmark');
    expect(html).toContain('NSA/CISA K8s Hardening');
    expect(html).toContain('NIST SP 800-53'); // Cross-tool activated via NIST-800-53-IA-5
    expect(html).toContain('Additional / Custom Standards');
    expect(html).toContain('ORG-FINOPS-01');
  });

  it('neutralizes XSS across all dynamic fields and scrubs raw secrets from output HTML', () => {
    const xss1 = '<script>alert(1)</script>';
    const xss2 = '"><img src=x onerror=alert(1)>';
    const xss3 = '</style><svg onload=alert(2)>';
    const rawAws = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const rawGh = ['ghp', '1234567890abcdefghijklmnop'].join('_');
    const rawStripe = ['sk', 'live', 'SyntheticStripeSecret0002'].join('_');
    const rawDb = 'postgres://root:TopSecretDbPass99@db.prod.local:5432/app';

    const html = renderComplianceHtml({
      tool: 'redactrail',
      generatedAt: xss1,
      files: [
        {
          name: `${xss2}.log`,
          inputSha256: xss3,
          outputSha256: xss1,
          findingCount: 1,
        },
      ],
      findings: [
        makeFinding({
          id: xss2,
          title: xss1,
          message: `${xss3} leaked ${rawAws} ${rawGh}`,
          remediation: `${xss2} rotate ${rawStripe}`,
          standards: [xss1],
          maskedExcerpt: `${xss2} ${rawDb}`,
        }),
      ],
    });

    expect(html).not.toContain(xss1);
    expect(html).not.toContain('<img src=x onerror=');
    expect(html).not.toContain('<svg onload=');
    expect(html).not.toMatch(/<script\b/i);
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');

    expect(html).not.toContain(rawAws);
    expect(html).not.toContain(rawGh);
    expect(html).not.toContain(rawStripe);
    expect(html).not.toContain('TopSecretDbPass99');
  });

  it('neutralizes runtime finding.severity XSS/attribute-breakout payloads and handles missing finding.standards cleanly', () => {
    const scriptSeverity = '"><script>alert(1)</script><span class="' as unknown as AuditFinding['severity'];
    const attrSeverity = '" autofocus onfocus=alert(1) x="' as unknown as AuditFinding['severity'];
    const protoSeverity = 'toString' as unknown as AuditFinding['severity'];
    const missingStandards = undefined as unknown as string[];

    const html = renderComplianceHtml({
      tool: 'pipeguard',
      generatedAt: '2026-11-27T16:50:00Z',
      files: [],
      findings: [
        makeFinding({
          id: 'PG-XSS-1',
          tool: 'pipeguard',
          severity: scriptSeverity,
          standards: ['OWASP-CICD-1'],
        }),
        makeFinding({
          id: 'PG-XSS-2',
          tool: 'pipeguard',
          severity: attrSeverity,
          standards: missingStandards,
        }),
        makeFinding({
          id: 'PG-PROTO-3',
          tool: 'pipeguard',
          severity: protoSeverity,
          standards: missingStandards,
        }),
      ],
    });

    expect(html).not.toMatch(/<script\b/i);
    expect(html).not.toMatch(/<[^>]*\bonfocus\s*=/i);
    expect(html).not.toMatch(/<[^>]*\bautofocus\b/i);
    expect(html).not.toContain('class="badge sev-"');
    expect(html).not.toContain('class="badge sev-toString"');
    expect(html).toContain(
      '<span class="badge sev-info">&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&lt;span class=&quot;</span>',
    );
    expect(html).toContain(
      '<span class="badge sev-info">&quot; autofocus onfocus=alert(1) x=&quot;</span>',
    );
    expect(html).toContain('<span class="badge sev-info">toString</span>');
  });

  it('scrubs JSON-quoted secrets, @-containing URI passwords, case-insensitive Bearer tokens, and single-asterisk passwords in HTML reports', () => {
    const html = renderComplianceHtml({
      tool: 'redactrail',
      generatedAt: '2026-11-27T16:50:00Z',
      files: [],
      findings: [
        makeFinding({
          id: 'RT-BYPASS-1',
          message:
            '{"password": "SuperJsonSecret123", "api_key": "JsonApiKey987654"} postgres://admin:P@ssword99@db.local:5432/prod',
          remediation:
            'Authorization: bearer OpaqueLowerToken987654321 and BEARER OpaqueUpperToken987654321',
          maskedExcerpt: 'password=MyP@ss*Word9876',
        }),
      ],
    });

    for (const leaked of [
      'SuperJsonSecret123',
      'JsonApiKey987654',
      'P@ssword99',
      'ssword99',
      'OpaqueLowerToken987654321',
      'OpaqueUpperToken987654321',
      'MyP@ss*Word9876',
    ]) {
      expect(html).not.toContain(leaked);
    }
  });

  it('handles nullish findings/files and prototype tool keys in buildFrameworkCoverage and renderComplianceHtml, and scrubs Redis/HAR/quoted-comma secrets', () => {
    const undefFindings = undefined as unknown as AuditFinding[];
    const nullFindings = null as unknown as AuditFinding[];

    expect(buildFrameworkCoverage('pipeguard', undefFindings).length).toBeGreaterThan(0);
    expect(buildFrameworkCoverage('redactrail', nullFindings).length).toBeGreaterThan(0);
    expect(buildFrameworkCoverage('__proto__' as unknown as 'pipeguard', undefFindings)).toEqual([]);
    expect(buildFrameworkCoverage('toString' as unknown as 'pipeguard', nullFindings)).toEqual([]);

    const html = renderComplianceHtml({
      tool: '__proto__' as unknown as 'pipeguard',
      generatedAt: '2026-11-27T17:15:00Z',
      files: [null as unknown as ComplianceReceiptInput['files'][number]],
      findings: [
        undefined as unknown as AuditFinding,
        makeFinding({
          id: 'RT-HAR-REDIS',
          message:
            'redis://:SuperRedisAuthPass99@redis.internal:6379/0 rediss://:SuperRedissAuthPass99@redis.internal:6380/0',
          remediation:
            '{"text":"{\\"password\\":\\"SuperHarEscaped123\\",\\"api_key\\":\\"HarEscapedKey9876\\"}"}',
          maskedExcerpt: '{"password": "SuperSecret,TailLeak999"}',
        }),
      ],
    });

    expect(html).toContain('PipeGuard');
    expect(html).not.toContain('[object Object]');
    for (const leaked of [
      'SuperRedisAuthPass99',
      'SuperRedissAuthPass99',
      'SuperHarEscaped123',
      'HarEscapedKey9876',
      'SuperSecret',
      'TailLeak999',
    ]) {
      expect(html).not.toContain(leaked);
    }
  });
});
