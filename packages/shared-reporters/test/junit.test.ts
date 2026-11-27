import { execFileSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import { toJunitXml, type AuditFinding } from '../src/index.js';

function assertStrictXml10Parseable(xml: string): void {
  execFileSync(
    'python3',
    ['-c', 'import sys, xml.etree.ElementTree as ET; ET.fromstring(sys.stdin.read())'],
    { input: xml, encoding: 'utf-8' },
  );
}

describe('@suite/reporters toJunitXml', () => {
  it('emits valid passing JUnit XML 1.0 when findings is empty', () => {
    const rtXml = toJunitXml('redactrail', []);
    expect(rtXml.startsWith('<?xml version="1.0" encoding="UTF-8"?>')).toBe(true);
    expect(rtXml).toContain('<testsuites name="RedacTrail" tests="1" failures="0" errors="0">');
    expect(rtXml).toContain('<testsuite name="redactrail" tests="1" failures="0" errors="0" skipped="0">');
    expect(rtXml).toContain('<testcase classname="redactrail"');
    expect(rtXml).not.toContain('<failure');
    assertStrictXml10Parseable(rtXml);

    const pgXml = toJunitXml('pipeguard', []);
    expect(pgXml).toContain('<testsuites name="PipeGuard" tests="1" failures="0" errors="0">');
    assertStrictXml10Parseable(pgXml);
  });

  it('emits exact test/failure counts and rich details for non-empty findings', () => {
    const findings: AuditFinding[] = [
      {
        id: 'PG-DOC-001',
        tool: 'pipeguard',
        severity: 'high',
        category: 'privilege',
        title: 'Container runs as root',
        message: 'No non-root USER instruction found in final build stage.',
        file: 'Dockerfile',
        line: 14,
        column: 1,
        standards: ['CIS-DOCKER-4.1'],
        remediation: 'Add USER 10001:10001 before CMD/ENTRYPOINT.',
        maskedExcerpt: 'FROM node:22-alpine',
      },
      {
        id: 'PG-DOC-002',
        tool: 'pipeguard',
        severity: 'medium',
        category: 'supply-chain',
        title: 'Mutable :latest tag',
        message: 'Base image uses mutable latest tag.',
        file: 'Dockerfile',
        line: 1,
        column: 6,
        standards: ['CIS-DOCKER-4.7'],
        remediation: 'Pin base image by immutable digest.',
      },
    ];

    const xml = toJunitXml('pipeguard', findings);
    expect(xml).toContain('tests="2" failures="2" errors="0"');
    expect(xml).toContain('type="HIGH:privilege"');
    expect(xml).toContain('type="MEDIUM:supply-chain"');
    expect(xml).toContain('Rule: PG-DOC-001');
    expect(xml).toContain('Standards: CIS-DOCKER-4.1');
    assertStrictXml10Parseable(xml);
  });

  it('remains strictly XML 1.0 well-formed on adversarial markup, control chars, lone surrogates, and emoji, with zero secret leaks', () => {
    const rawAws = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const rawGh = ['ghp', '1234567890abcdefghijklmnop'].join('_');

    const adversarialFinding: AuditFinding = {
      id: 'RT-ADV-001',
      tool: 'redactrail',
      severity: 'critical',
      category: 'secret',
      title: 'Leak <script>alert(1)</script> ]]> "\' & 🔒',
      message:
        `Exposed ${rawAws} </failure><testcase/> \u0000\u0007\u000B\u000C\u001F\uFFFE\uFFFF\uD800\uDC00 🔒`,
      file: 'logs/prod & "qa" <1>.log',
      line: 3,
      column: 9,
      standards: ['SOC2-CC6.1', 'NIST-800-53-SC-28'],
      remediation: `Rotate ${rawGh} and scrub logs.`,
      maskedExcerpt: `token=${rawGh} ]]>`,
    };

    const xml = toJunitXml('redactrail', [adversarialFinding]);
    assertStrictXml10Parseable(xml);

    expect(xml).not.toContain(rawAws);
    expect(xml).not.toContain(rawGh);
    expect(xml).not.toContain('<script>');
    expect(xml).not.toContain('</failure><testcase/>');
    expect(xml).not.toContain(']]>');
    expect(xml).toContain('🔒');
  });

  it('scrubs JSON-quoted secrets, @-containing URI passwords, case-insensitive Bearer tokens, and single-asterisk passwords in JUnit XML', () => {
    const finding: AuditFinding = {
      id: 'RT-BYPASS-JUNIT',
      tool: 'redactrail',
      severity: 'high',
      category: 'secret',
      title: 'Bypass regression check',
      message:
        '{"password": "SuperJsonSecret123", "api_key": "JsonApiKey987654"} postgres://admin:P@ssword99@db.local:5432/prod',
      file: 'logs/har.json',
      line: 10,
      column: 2,
      standards: ['SOC2-CC6.1'],
      remediation:
        'Authorization: bearer OpaqueLowerToken987654321 and BEARER OpaqueUpperToken987654321',
      maskedExcerpt: 'password=MyP@ss*Word9876',
    };

    const xml = toJunitXml('redactrail', [finding]);
    assertStrictXml10Parseable(xml);

    for (const leaked of [
      'SuperJsonSecret123',
      'JsonApiKey987654',
      'P@ssword99',
      'ssword99',
      'OpaqueLowerToken987654321',
      'OpaqueUpperToken987654321',
      'MyP@ss*Word9876',
    ]) {
      expect(xml).not.toContain(leaked);
    }
  });

  it('handles nullish findings and prototype-property tool names cleanly without leaking native Object.prototype text', () => {
    const undefFindings = undefined as unknown as AuditFinding[];
    const nullFindings = null as unknown as AuditFinding[];

    for (const badFindings of [undefFindings, nullFindings]) {
      const xml = toJunitXml('pipeguard', badFindings);
      assertStrictXml10Parseable(xml);
      expect(xml).toContain('tests="1" failures="0" errors="0"');
    }

    for (const protoTool of ['__proto__', 'toString', 'constructor', undefined]) {
      const xml = toJunitXml(protoTool as unknown as 'pipeguard', []);
      assertStrictXml10Parseable(xml);
      expect(xml).toContain('<testsuites name="ZeroEgress" tests="1" failures="0" errors="0">');
      expect(xml).toContain('<testsuite name="zeroegress"');
      expect(xml).toContain('name="No findings detected"');
      expect(xml).not.toContain('[native code]');
      expect(xml).not.toContain('[object Object]');
    }
  });

  it('scrubs Redis empty-username URIs, HAR escaped JSON secrets, quoted comma values, and secrets inside finding.id/category/file', () => {
    const xml = toJunitXml('redactrail', [
      {
        id: 'RT-password=RuleIdSecret999',
        tool: 'redactrail',
        severity: 'high',
        category: 'cat-redis://:CatRedisPass99@redis.internal:6379/0',
        title: 'HAR and Redis leak',
        message:
          'redis://:SuperRedisAuthPass99@redis.internal:6379/0 rediss://:SuperRedissAuthPass99@redis.internal:6380/0',
        file: 'dumps/redis://:FileRedisPass99@redis.internal:6379/0.log',
        line: 5,
        column: 1,
        standards: ['SOC2-CC6.1'],
        remediation:
          '{"text":"{\\"password\\":\\"SuperHarEscaped123\\",\\"api_key\\":\\"HarEscapedKey9876\\"}"}',
        maskedExcerpt: '{"password": "SuperSecret,TailLeak999"}',
      },
    ]);

    assertStrictXml10Parseable(xml);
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
      expect(xml).not.toContain(leaked);
    }
  });
});
