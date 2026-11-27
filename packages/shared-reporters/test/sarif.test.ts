import { describe, expect, it } from 'vitest';
import { toSarif, type AuditFinding, type SarifLog } from '../src/index.js';

function makeFinding(overrides: Partial<AuditFinding> = {}): AuditFinding {
  return {
    id: 'PG-GHA-001',
    tool: 'pipeguard',
    severity: 'high',
    category: 'rce',
    title: 'Untrusted pull_request_target checkout',
    message: 'Checking out PR head in pull_request_target permits arbitrary code execution.',
    file: '.github/workflows/ci.yml',
    line: 12,
    column: 7,
    standards: ['OWASP-CICD-4', 'SOC2-CC6.1'],
    remediation: 'Use pull_request trigger or avoid checking out untrusted PR head refs.',
    fixable: true,
    maskedExcerpt: 'ref: ${{ github.event.pull_request.head.sha }}',
    ...overrides,
  };
}

describe('@suite/reporters toSarif', () => {
  it('emits valid OASIS SARIF 2.1.0 for empty findings', () => {
    const raw = toSarif({ tool: 'redactrail', version: '1.2.3', findings: [] });
    const parsed = JSON.parse(raw) as SarifLog;

    expect(parsed.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(parsed.version).toBe('2.1.0');
    expect(parsed.runs).toHaveLength(1);
    const run = parsed.runs[0];
    expect(run?.tool.driver.name).toBe('RedacTrail');
    expect(run?.tool.driver.version).toBe('1.2.3');
    expect(run?.tool.driver.semanticVersion).toBe('1.2.3');
    expect(run?.tool.driver.rules).toEqual([]);
    expect(run?.results).toEqual([]);
  });

  it('omits semanticVersion for non-semver version tags', () => {
    const raw = toSarif({ tool: 'pipeguard', version: 'dev-snapshot', findings: [] });
    const parsed = JSON.parse(raw) as SarifLog;
    const driver = parsed.runs[0]?.tool.driver;
    expect(driver?.name).toBe('PipeGuard');
    expect(driver?.version).toBe('dev-snapshot');
    expect(driver && 'semanticVersion' in driver).toBe(false);
  });

  it('deduplicates repeated rules, maps exact ruleIndex, upgrades severity, and unions standards', () => {
    const findings: AuditFinding[] = [
      makeFinding({ id: 'PG-001', severity: 'medium', standards: ['OWASP-CICD-4'], line: 10 }),
      makeFinding({ id: 'PG-002', severity: 'low', standards: ['CIS-DOCKER-4.1'], line: 20 }),
      makeFinding({
        id: 'PG-001',
        severity: 'critical',
        standards: ['OWASP-CICD-4', 'ISO-27001-A8'],
        line: 30,
      }),
      makeFinding({ id: 'PG-003', severity: 'info', standards: [], line: 40 }),
    ];

    const parsed = JSON.parse(
      toSarif({ tool: 'pipeguard', version: 'v2.0.0', findings }),
    ) as SarifLog;
    const run = parsed.runs[0];
    expect(run?.tool.driver.semanticVersion).toBe('2.0.0');
    expect(run?.tool.driver.rules).toHaveLength(3);
    expect(run?.results).toHaveLength(4);

    // Every result ruleIndex points to matching ruleId
    for (const res of run?.results ?? []) {
      expect(run?.tool.driver.rules[res.ruleIndex]?.id).toBe(res.ruleId);
    }

    // PG-001 upgraded from medium -> critical
    const pg001 = run?.tool.driver.rules[0];
    expect(pg001?.id).toBe('PG-001');
    expect(pg001?.defaultConfiguration.level).toBe('error');
    expect(pg001?.properties.severity).toBe('critical');
    expect(pg001?.properties['security-severity']).toBe('9.5');
    expect(typeof pg001?.properties['security-severity']).toBe('string');
    expect(pg001?.properties.tags).toEqual(['OWASP-CICD-4', 'ISO-27001-A8']);

    // Severity -> level & security-severity checks
    expect(run?.results[0]?.level).toBe('warning');
    expect(run?.results[1]?.level).toBe('note');
    expect(run?.results[2]?.level).toBe('error');
    expect(run?.results[3]?.level).toBe('note');
    expect(run?.tool.driver.rules[1]?.properties['security-severity']).toBe('2.5');
    expect(run?.tool.driver.rules[2]?.properties['security-severity']).toBe('0.0');
  });

  it('normalizes artifact URIs and clamps invalid line/column/endLine/endColumn regions', () => {
    const findings: AuditFinding[] = [
      makeFinding({
        file: 'C:\\repo\\sub dir\\ci #1?.yml',
        line: 0,
        column: -3,
        endLine: 0,
        endColumn: 0,
      }),
      makeFinding({
        id: 'PG-PATH-2',
        file: '../../etc/passwd',
        line: Number.NaN,
        column: 5,
        endLine: 1,
        endColumn: 2,
      }),
      makeFinding({
        id: 'PG-PATH-3',
        file: '',
        line: 4,
        column: 10,
        endLine: 6,
        endColumn: 2,
      }),
    ];

    const parsed = JSON.parse(toSarif({ tool: 'pipeguard', version: '1.0.0', findings })) as SarifLog;
    const results = parsed.runs[0]?.results ?? [];

    expect(results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
      'repo/sub%20dir/ci%20%231%3F.yml',
    );
    expect(results[0]?.locations[0]?.physicalLocation.region).toMatchObject({
      startLine: 1,
      startColumn: 1,
      endLine: 1,
      endColumn: 1,
    });

    expect(results[1]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe('etc/passwd');
    expect(results[1]?.locations[0]?.physicalLocation.region).toMatchObject({
      startLine: 1,
      startColumn: 5,
      endLine: 1,
      endColumn: 5,
    });

    expect(results[2]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe('input');
    expect(results[2]?.locations[0]?.physicalLocation.region).toMatchObject({
      startLine: 4,
      startColumn: 10,
      endLine: 6,
      endColumn: 2,
    });
  });

  it('guarantees zero raw secret leakage in serialized SARIF JSON', () => {
    const rawAws = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const rawGh = ['ghp', '1234567890abcdefghijklmnop'].join('_');
    const rawStripe = ['sk', 'live', 'SyntheticStripeSecret0001'].join('_');
    const rawJwt = [
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
      'eyJzdWIiOiJ1c2VyIn0',
      'SignaturePayloadBytes1234567890',
    ].join('.');

    const rawSarif = toSarif({
      tool: 'redactrail',
      version: '1.0.0',
      findings: [
        makeFinding({
          id: 'RT-AWS-001',
          tool: 'redactrail',
          message: `Found leaked key ${rawAws} and ${rawGh}`,
          maskedExcerpt: `stripe=${rawStripe} jwt=${rawJwt}`,
          remediation: `Rotate ${rawAws} immediately.`,
        }),
      ],
    });

    expect(rawSarif).not.toContain(rawAws);
    expect(rawSarif).not.toContain(rawGh);
    expect(rawSarif).not.toContain(rawStripe);
    expect(rawSarif).not.toContain(rawJwt);
    expect(() => JSON.parse(rawSarif)).not.toThrow();
  });

  it('handles lone UTF-16 surrogates, valid astral emoji, and leading-slash drive prefixes in finding.file without throwing', () => {
    const rawSarif = toSarif({
      tool: 'redactrail',
      version: '1.0.0',
      findings: [
        makeFinding({ id: 'RT-SURR-1', tool: 'redactrail', file: 'dir/bad\uD800file.env' }),
        makeFinding({ id: 'RT-EMOJI-2', tool: 'redactrail', file: 'dir/🔒.env' }),
        makeFinding({ id: 'RT-DRIVE-3', tool: 'redactrail', file: '///C:/dir/sub/file.yml' }),
      ],
    });
    const parsed = JSON.parse(rawSarif) as SarifLog;
    const results = parsed.runs[0]?.results ?? [];

    expect(results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe('dir/badfile.env');
    expect(results[1]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
      'dir/%F0%9F%94%92.env',
    );
    expect(results[2]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
      'dir/sub/file.yml',
    );
  });

  it('scrubs JSON-quoted secrets, @-containing URI passwords, case-insensitive Bearer tokens, and single-asterisk passwords in SARIF', () => {
    const rawSarif = toSarif({
      tool: 'redactrail',
      version: '1.0.0',
      findings: [
        makeFinding({
          id: 'RT-BYPASS-SARIF',
          tool: 'redactrail',
          message:
            '{"password": "SuperJsonSecret123", "api_key": "JsonApiKey987654"} postgres://admin:P@ssword99@db.local:5432/prod',
          remediation: 'Authorization: bearer OpaqueLowerToken987654321 BEARER OpaqueUpperToken987654321',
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
      expect(rawSarif).not.toContain(leaked);
    }
    expect(() => JSON.parse(rawSarif)).not.toThrow();
  });

  it('handles nullish findings and prototype-property tool names without crashing or omitting required SARIF driver fields', () => {
    const undefFindings = undefined as unknown as AuditFinding[];
    const nullFindings = null as unknown as AuditFinding[];

    for (const badFindings of [undefFindings, nullFindings]) {
      const parsed = JSON.parse(
        toSarif({ tool: 'pipeguard', version: '1.0.0', findings: badFindings }),
      ) as SarifLog;
      expect(parsed.runs[0]?.tool.driver.name).toBe('PipeGuard');
      expect(parsed.runs[0]?.results).toEqual([]);
    }

    const mixedFindings = [
      undefined as unknown as AuditFinding,
      null as unknown as AuditFinding,
      makeFinding({ id: 'PG-VALID-1' }),
    ];
    const parsedMixed = JSON.parse(
      toSarif({ tool: 'pipeguard', version: '1.0.0', findings: mixedFindings }),
    ) as SarifLog;
    expect(parsedMixed.runs[0]?.results).toHaveLength(1);

    for (const protoTool of ['__proto__', 'toString', 'constructor', undefined]) {
      const parsed = JSON.parse(
        toSarif({
          tool: protoTool as unknown as 'pipeguard',
          version: '1.0.0',
          findings: [],
        }),
      ) as SarifLog;
      const driver = parsed.runs[0]?.tool.driver;
      expect(driver?.name).toBe('PipeGuard');
      expect(driver?.informationUri).toBe(
        'https://nguyenthanhthe.github.io/survival-venture-01/pipeguard/',
      );
    }
  });

  it('scrubs Redis empty-username URIs, HAR escaped JSON secrets, quoted comma values, and secrets inside finding.id/category/file', () => {
    const rawSarif = toSarif({
      tool: 'redactrail',
      version: '1.0.0',
      findings: [
        makeFinding({
          id: 'RT-password=RuleIdSecret999',
          tool: 'redactrail',
          category: 'cat-redis://:CatRedisPass99@redis.internal:6379/0',
          file: 'dumps/redis://:FileRedisPass99@redis.internal:6379/0.log',
          message:
            'redis://:SuperRedisAuthPass99@redis.internal:6379/0 rediss://:SuperRedissAuthPass99@redis.internal:6380/0',
          remediation:
            '{"text":"{\\"password\\":\\"SuperHarEscaped123\\",\\"api_key\\":\\"HarEscapedKey9876\\"}"}',
          maskedExcerpt: '{"password": "SuperSecret,TailLeak999"}',
        }),
      ],
    });

    for (const leaked of [
      'RuleIdSecret999',
      'CatRedisPass99',
      'FileRedisPass99',
      'SuperRedisAuthPass99',
      'SuperRedissAuthPass99',
      'SuperHarEscaped123',
      'HarEscapedKey9876',
      'SuperSecret',
      'TailLeak999',
    ]) {
      expect(rawSarif).not.toContain(leaked);
    }
    expect(() => JSON.parse(rawSarif)).not.toThrow();
  });
});
