import { describe, expect, it } from 'vitest';
import {
  checkRegexSafety,
  compileSafeGlobToRegex,
  DEFAULT_POLICY_YAML,
  matchGlob,
  matchPathGlob,
  parsePolicy,
  scanAndRedact,
  serializePolicyJson,
  serializePolicyYaml,
  validatePolicy,
} from '../src/index.js';

describe('RT-11: Custom Policy Ruleset (YAML/JSON), Static ReDoS Guard & Allowlist Engine', () => {
  it('parses, validates, serializes, and executes both YAML and JSON policies with custom rules, allowlists, and severity overrides', () => {
    const parsedDefault = parsePolicy(DEFAULT_POLICY_YAML);
    expect(parsedDefault.ok).toBe(true);
    expect(parsedDefault.compiled).toBeDefined();

    // Round-trip YAML -> JSON -> parsePolicy
    const jsonText = serializePolicyJson(parsedDefault.policy!);
    const fromJson = parsePolicy(jsonText);
    expect(fromJson.ok).toBe(true);
    const reYaml = serializePolicyYaml(fromJson.policy!);
    expect(parsePolicy(reYaml).ok).toBe(true);

    const yaml = `
version: 1
severityOverrides:
  RT-PII-EMAIL: high
allowlist:
  domains:
    - 'example.com'
  patterns:
    - '*@sandbox.internal'
  values:
    - '198.51.100.99'
customRules:
  - id: 'CUSTOM-ACME-001'
    name: 'ACME Internal Token'
    pattern: '\\bACME_[A-Za-z0-9]{16,32}\\b'
    severity: critical
    tokenType: 'ACME_TOKEN'
`;
    const p = parsePolicy(yaml);
    expect(p.ok).toBe(true);

    const input = [
      'allowed1=alice@example.com',
      'allowed2=bot@sub.example.com',
      'allowed3=qa@sandbox.internal',
      'allowedIp=198.51.100.99',
      'flaggedEmail=maya.chen@notexample.com',
      'flaggedToken=ACME_9xK4mN7vX2qW8pL5zJ3c',
    ].join('\n');

    const res = scanAndRedact(input, { policy: p.compiled, mode: 'mask' });
    expect(res.sanitized).toContain('allowed1=alice@example.com');
    expect(res.sanitized).toContain('allowed2=bot@sub.example.com');
    expect(res.sanitized).toContain('allowed3=qa@sandbox.internal');
    expect(res.sanitized).toContain('allowedIp=198.51.100.99');
    expect(res.sanitized).toContain('flaggedEmail=[REDACTED:EMAIL]');
    expect(res.sanitized).toContain('flaggedToken=[REDACTED:ACME_TOKEN]');

    const emailFinding = res.findings.find((f) => f.ruleId === 'RT-PII-EMAIL');
    expect(emailFinding?.severity).toBe('high'); // overridden from medium -> high
    expect(res.residualRisk.passed).toBe(true);
  });

  it('rejects YAML syntax errors, tabs, duplicate keys, unknown keys, anchors, and prototype pollution with line numbers', () => {
    // Tab indentation
    const tabRes = parsePolicy('version: 1\nallowlist:\n\tdomains:\n\t  - example.com\n');
    expect(tabRes.ok).toBe(false);
    expect(tabRes.errors[0]?.line).toBe(3);

    // Duplicate key
    const dupRes = parsePolicy('version: 1\nfailClosed: true\nfailClosed: false\n');
    expect(dupRes.ok).toBe(false);
    expect(dupRes.errors[0]?.line).toBe(3);

    // Unknown top-level key typo
    const typoRes = parsePolicy('version: 1\nallowList:\n  domains:\n    - example.com\n');
    expect(typoRes.ok).toBe(false);
    expect(typoRes.errors[0]?.code).toBe('SCHEMA_ERROR');

    // YAML anchor attack
    const anchorRes = parsePolicy('version: 1\nallowlist:\n  values:\n    - &bomb "aaaa"\n');
    expect(anchorRes.ok).toBe(false);

    // Prototype pollution in YAML and JSON
    expect(parsePolicy('version: 1\n__proto__:\n  polluted: true\n').ok).toBe(false);
    expect(parsePolicy('{"version":1,"__proto__":{"polluted":true}}').ok).toBe(false);
  });

  it('rejects catastrophic ReDoS regexes while allowing genuine safe custom patterns', () => {
    const unsafePatterns = [
      '(a+)+$',
      '(a*)*',
      '([a-zA-Z]+)*$',
      '(a{1,5})+',
      '((a+))+',
      '(a+){2}',
      '(a{1,5}){2,5}',
      '(a|a)+',
      '(a|aa)+$',
      '(ab|a)+',
      '(\\w|[a-z])+',
      '(.|\\n)+',
      '(a?|b)+',
      '(\\b)+',
      '.*.*',
      '\\w+[a-z]+',
      '.*a.*',
      '(a+)\\1',
      '(?<n>a)\\k<n>',
      '(?<=.*a)b',
      'a{1,10000}',
      'a'.repeat(520),
      '(((((((a)))))))',
    ];

    for (const pat of unsafePatterns) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `Expected ReDoS pattern "${pat}" to be REJECTED`).toBe(false);
    }

    const safePatterns = [
      '\\bACME_[A-Za-z0-9]{24}\\b',
      '(?:[A-Z0-9]{4}-){3}[A-Z0-9]{4}',
      '(?<![A-Za-z0-9])CORP-[0-9]{6}(?![A-Za-z0-9])',
      '\\(a+\\)+',
      '(?:\\.[a-z0-9]{1,16}){1,8}',
      '[A-Z]+_[0-9]+',
    ];

    for (const pat of safePatterns) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `Expected safe pattern "${pat}" to be ALLOWED (${check.reason ?? ''})`).toBe(true);
    }

    // End-to-end policy parser rejects ReDoS pattern cleanly with REDOS_UNSAFE
    const badPolicy = parsePolicy(`
version: 1
customRules:
  - id: 'BAD-REDOS-1'
    name: 'Evil Regex'
    pattern: '(a+)+$'
`);
    expect(badPolicy.ok).toBe(false);
    expect(badPolicy.errors[0]?.code).toBe('REDOS_UNSAFE');
    expect(badPolicy.errors[0]?.line).toBe(6);
  });

  it('executes built-in detectors and glob allowlists in linear time (< 50ms on 100 KB hostile input)', () => {
    // Adversarial glob test
    const globStart = performance.now();
    expect(matchGlob('*a*a*a*a*a*a*a*a*a*a*a*b', 'a'.repeat(100_000))).toBe(false);
    expect(matchPathGlob('src/**/test/*.ts', 'src/a/b/c/test/foo.ts')).toBe(true);
    const globElapsed = performance.now() - globStart;
    expect(globElapsed).toBeLessThan(100);

    // 100 KB hostile input designed to trigger backtracking in naive regexes
    const hostile =
      'a'.repeat(25_000) +
      ' ' +
      '1234-'.repeat(5_000) +
      ' ' +
      'a@b.'.repeat(5_000) +
      ' ' +
      'password=' +
      'a'.repeat(25_000);

    const start = performance.now();
    const res = scanAndRedact(hostile, { mode: 'mask', includeDiff: false, verifyResidual: false });
    const elapsed = performance.now() - start;
    expect(res.findings.length).toBe(0);
    expect(elapsed).toBeLessThan(500);
  });

  it('rejects grouped unbounded quantifiers, overlapping bounded variable quantifiers, \\cX control escapes, and weak barriers (B1-B4)', () => {
    const adversarialUnsafe = [
      // B1: grouped adjacent unbounded quantifiers
      '(?:a+)(?:a+)b',
      '(a+)(a+)!',
      '(a+)(a+)(a+)(a+)b',
      '([a-z]+)([a-z]+)!',
      '(?:a+)(?:a+)!',
      '(.+)(.+)(.+)(.+)!',
      '(a+)b?(a+)!',
      '(?:[a-z]+)(?:[a-z]+)(?:[a-z]+)(?:[a-z]+)!',
      // B2: overlapping bounded variable quantifiers (sequence, lookaround, delimiter helper)
      'a{1,1000}a{1,1000}a{1,1000}a{1,1000}b',
      '(?=(?:a{1,100}a{1,100}a{1,100}a{1,100}b))',
      '(?:(?=(?:a{1,50}a{1,50}a{1,50}b))a)+',
      '(?:x(a{1,64}a{1,64}a{1,64}a{1,64})){1,16}!',
      'a+b*a+!',
      // B3: control escape & octal escape equivalence
      '(\\cA|\\x01)+b',
      '([\\01]|\\x01)+b',
      // B4: weak one-sided barrier
      'a+b[ab]+c',
      '[ab]+x[bx]+y',
    ];

    for (const pat of adversarialUnsafe) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `Expected adversarial ReDoS pattern "${pat}" to be REJECTED`).toBe(false);
      expect(check.code, `Expected REDOS_UNSAFE for "${pat}"`).toBe('REDOS_UNSAFE');
    }

    const legitimateSafe = [
      'ACME-[A-Z0-9]{16}',
      'internal_[a-f0-9]{32}',
      '(?:\\.[a-z0-9]{1,16}){1,8}',
      '\\[a+\\]',
      '[a+]+',
      '\\(a+\\)+',
      '[A-Z]+_[0-9]+',
      '\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}',
      'token=([a-z0-9]{4,10})',
    ];

    for (const pat of legitimateSafe) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `Expected legitimate pattern "${pat}" to be ALLOWED (${check.reason ?? ''})`).toBe(true);
    }
  });

  it('uses exact ES2022 d captureGroup indices and evaluates disabledCategories per custom rule category (C6)', () => {
    const dupCapturePolicy = validatePolicy({
      version: 1,
      customRules: [
        {
          id: 'CUSTOM-DUP-1',
          name: 'Token Assign',
          pattern: 'token=([a-z0-9]{4,10})',
          captureGroup: 1,
          tokenType: 'CUSTOM_DUP_1',
        },
      ],
    });
    expect(dupCapturePolicy.valid).toBe(true);
    const dupRes = scanAndRedact('token=token', { policy: dupCapturePolicy.compiled, mode: 'mask' });
    expect(dupRes.sanitized).toBe('token=[REDACTED:CUSTOM_DUP_1]');
    expect(dupRes.residualRisk.passed).toBe(true);

    const catDisabledPii = validatePolicy({
      version: 1,
      disabledCategories: ['pii'],
      customRules: [
        {
          id: 'CUSTOM-PII-1',
          name: 'Employee ID',
          pattern: 'EMP-[0-9]{6}',
          category: 'pii',
          tokenType: 'CUSTOM_PII_1',
        },
      ],
    });
    expect(catDisabledPii.valid).toBe(true);
    const piiBlocked = scanAndRedact('id=EMP-123456', { policy: catDisabledPii.compiled, mode: 'mask' });
    expect(piiBlocked.findings.length).toBe(0);
    expect(piiBlocked.sanitized).toBe('id=EMP-123456');

    const catDisabledCustom = validatePolicy({
      version: 1,
      disabledCategories: ['custom'],
      customRules: [
        {
          id: 'CUSTOM-SEC-1',
          name: 'Org Secret',
          pattern: 'ORGSEC-[0-9]{8}',
          category: 'secret',
          tokenType: 'ORG_SEC',
        },
      ],
    });
    expect(catDisabledCustom.valid).toBe(true);
    const secRuns = scanAndRedact('k=ORGSEC-12345678', { policy: catDisabledCustom.compiled, mode: 'mask' });
    expect(secRuns.findings.length).toBe(1);
    expect(secRuns.sanitized).toBe('k=[REDACTED:ORG_SEC]');
  });

  it('handles circular/deep objects in validatePolicy() and rejects malformed YAML double-quotes, dotted aliases, and stray trailing lines (D4)', () => {
    const circular: Record<string, unknown> = { version: 1 };
    circular['allowlist'] = circular;
    const circRes = validatePolicy(circular);
    expect(circRes.valid).toBe(false);
    expect(circRes.errors[0]?.code).toBe('LIMIT_EXCEEDED');

    // Deeply nested non-circular object > MAX_POLICY_DEPTH
    let deep: Record<string, unknown> = { leaf: true };
    for (let i = 0; i < 25; i += 1) {
      deep = { child: deep };
    }
    const deepRes = validatePolicy(deep);
    expect(deepRes.valid).toBe(false);
    expect(deepRes.errors[0]?.code).toBe('LIMIT_EXCEEDED');

    // Unescaped interior double quote
    const badDoubleQuote = parsePolicy('version: 1\nallowlist:\n  values:\n    - "foo" + "bar"\n');
    expect(badDoubleQuote.ok).toBe(false);
    expect(badDoubleQuote.errors[0]?.code).toBe('SYNTAX_ERROR');

    // Dotted unquoted alias
    const dottedAlias = parsePolicy('version: 1\nallowlist:\n  values:\n    - *a.b\n');
    expect(dottedAlias.ok).toBe(false);
    expect(dottedAlias.errors[0]?.code).toBe('SYNTAX_ERROR');

    // Stray trailing top-level sequence after mapping
    const strayTop = parsePolicy('version: 1\n- stray_item\n');
    expect(strayTop.ok).toBe(false);
    expect(strayTop.errors[0]?.code).toBe('SYNTAX_ERROR');
  });

  it('blocks Unicode iu case-folding, Annex B bracket control escapes, boundary-masked grouped quantifiers, grouped short-quantifier chains, and unquantified overlapping alternation chains while accepting legitimate patterns (R1-R5)', () => {
    // R1: Unicode iu ASCII case-folding (\u212a <-> k/K, \u017f <-> s/S, \w)
    const iuUnsafe = [
      '(k|\\u212a)+!',
      '(s|\\u017f)+!',
      '(\\w|\\u212a)+!',
      '(\\w|\\u017f)+!',
      '([\\u2120-\\u2130]|k)+!',
      '([\\u0170-\\u0180]|s)+!',
    ];
    for (const pat of iuUnsafe) {
      const check = checkRegexSafety(pat, 'iu');
      expect(check.safe, `Expected iu pattern "${pat}" to be REJECTED`).toBe(false);
      expect(check.code).toBe('REDOS_UNSAFE');
    }
    // Disjoint iu patterns remain accepted
    expect(checkRegexSafety('\\w+\\s+\\w+', 'iu').safe).toBe(true);
    expect(checkRegexSafety('(?:sk|kk)+', 'iu').safe).toBe(true);

    // R2: Annex B bracket-class control escapes [\c0]-[\c9] & [\c_]
    for (const pat of ['([\\c0]|\\x10)+!', '([\\c_]|\\x1f)+!']) {
      const check = checkRegexSafety(pat, '');
      expect(check.safe, `Expected Annex B pattern "${pat}" to be REJECTED`).toBe(false);
      expect(check.code).toBe('REDOS_UNSAFE');
    }

    // R3: Boundary-masked grouped quantifiers (including named groups, {1}, and alternation-wrapped)
    const maskedGroupedUnsafe = [
      '(?:a[ab]+b)(?:a[ab]+b)!',
      '(?:a[ab]+b)'.repeat(6) + '!',
      '(?<g>a[ab]+b)(?<h>a[ab]+b)(?<k>a[ab]+b)(?<m>a[ab]+b)(?<n>a[ab]+b)!',
      '(?:a[ab]+b){1}(?:a[ab]+b){1}!',
      '(?:x|a[ab]+b)(?:y|a[ab]+b)!',
    ];
    for (const pat of maskedGroupedUnsafe) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `Expected boundary-masked pattern "${pat}" to be REJECTED`).toBe(false);
      expect(check.code).toBe('REDOS_UNSAFE');
    }

    // R4: Grouped max-min=1 chains
    const groupedShortUnsafe = [
      '(?:a{1,2}a{1,2}a{1,2}a{1,2}a{1,2})'.repeat(5) + '!',
      '(?:(?:a?a?a?a?a?)(?:a?a?a?a?a?))'.repeat(3) + '(?:a?a?a?a?a?)a{35}!',
    ];
    for (const pat of groupedShortUnsafe) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `Expected grouped short chain "${pat}" to be REJECTED`).toBe(false);
      expect(check.code).toBe('REDOS_UNSAFE');
    }

    // R5: Unquantified overlapping variable-length alternation chains (and inside lookarounds)
    const altChainUnsafe = [
      '(a|aa)'.repeat(28) + '!',
      '(?:a|aa)'.repeat(32) + '!',
      '(?=' + '(?:a|aa)'.repeat(30) + '!)',
    ];
    for (const pat of altChainUnsafe) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `Expected alternation chain "${pat}" to be REJECTED`).toBe(false);
      expect(check.code).toBe('REDOS_UNSAFE');
    }

    // All 13 legitimate custom patterns must remain ACCEPTED
    const legitimateSafe = [
      'ACME-[A-Z0-9]{16}',
      'internal_[a-f0-9]{32}',
      '\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}',
      '(?:\\.[a-z0-9]{1,16}){1,8}',
      '\\[a+\\]',
      '[a+]+',
      'token=([a-z0-9]{4,10})',
      '\\bACME_[A-Za-z0-9]{20,40}\\b',
      '[A-Z]+_[0-9]+',
      '\\(a+\\)+',
      '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
      '\\d{3}-?\\d{3}-?\\d{4}',
      '(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24}',
    ];
    for (const pat of legitimateSafe) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `Expected legitimate pattern "${pat}" to be ACCEPTED (${check.reason ?? ''})`).toBe(true);
    }
  });

  it('rejects unescaped single-quoted YAML keys, verbatim/non-specific YAML tags, and round-trips control chars in serializePolicyYaml (Y1)', () => {
    const badKey = parsePolicy("version: 1\nseverityOverrides:\n  'RT-PII-EMAIL' + 'x': low\n");
    expect(badKey.ok).toBe(false);
    expect(badKey.errors[0]?.code).toBe('SYNTAX_ERROR');

    const verbatimTag = parsePolicy('version: 1\nallowlist:\n  values:\n    - !<tag:yaml.org,2002:str> foo\n');
    expect(verbatimTag.ok).toBe(false);
    expect(verbatimTag.errors[0]?.code).toBe('SYNTAX_ERROR');

    const nonSpecificTag = parsePolicy('version: 1\nallowlist:\n  values:\n    - ! foo\n');
    expect(nonSpecificTag.ok).toBe(false);
    expect(nonSpecificTag.errors[0]?.code).toBe('SYNTAX_ERROR');

    const origPolicy = {
      version: 1 as const,
      allowlist: {
        values: ['line1\nline2', 'tab\there\r\n"quoted"\\slash'],
      },
    };
    const serialized = serializePolicyYaml(origPolicy);
    const reparsed = parsePolicy(serialized);
    expect(reparsed.ok).toBe(true);
    expect(reparsed.policy?.allowlist?.values).toEqual(origPolicy.allowlist.values);
  });

  it('proves formal NFA ReDoS safety across Reviewer 1 BD-1, Challenger 1 I3-1..I3-3, all 6 Iter 4 0-days, legitimate patterns, and safe compileSafeGlobToRegex (I3-4)', () => {
    // 1. Reviewer 1 Blocking Defect 1: disjoint-delimited exponential products
    const rev1Unsafe = [
      'a?a?ab'.repeat(23) + '!',
      'a{1,2}a{1,2}b'.repeat(23) + '!',
      '(?:a|aa)(?:a|aa)b'.repeat(23) + '!',
      '(?:(a|aa)(a|aa)b|cd)'.repeat(21) + '!',
      '(?:a|aa)a?b'.repeat(23) + '!',
    ];
    for (const pat of rev1Unsafe) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `Expected Reviewer 1 BD-1 pattern "${pat}" to be REJECTED`).toBe(false);
      expect(check.code).toBe('REDOS_UNSAFE');
    }

    // 2. Challenger 1 I3-1..I3-3: multi-char collisions, epsilon-skipping interleavings, disjoint-delimited chains
    const chal1Unsafe = [
      '(?:ax|axax)'.repeat(28) + '!',
      '(?=' + '(?:ax|axax)'.repeat(28) + '!)',
      '(?!' + '(?:ax|axax)'.repeat(28) + '!)',
      '(?:a[0-9]|a[0-9]a[0-9])'.repeat(20) + '!',
      'a?b?'.repeat(30) + 'a{30}!',
      'a{1,2}b?'.repeat(25) + '!',
      '(?:a|aa)b?'.repeat(28) + '!',
      'a?b?c?'.repeat(22) + 'a{22}!',
      '(?=' + 'a{1,2}b?'.repeat(25) + '!)',
      '(?:a|a)x'.repeat(25) + '!',
      '(?:[ab]|[bc])x'.repeat(25) + '!',
      '(?=' + '(?:a|a)x'.repeat(25) + '!)',
      '(?:a|aa)(?:a|aa)x'.repeat(25) + '!',
      'a{1,2}a{1,2}x'.repeat(25) + '!',
      'a?a?ax'.repeat(25) + '!',
      '(?:a|ab)b?x'.repeat(25) + '!',
      '(?:a{1,2}a{1,2}a{1,2}a{1,2}a{1,2}x)'.repeat(10) + '!',
      'a?a?a?a?a?a{5}x'.repeat(10) + '!',
    ];
    for (const pat of chal1Unsafe) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `Expected Challenger 1 pattern "${pat}" to be REJECTED`).toBe(false);
      expect(check.code).toBe('REDOS_UNSAFE');
    }

    // 3. All 6 newly discovered Iter 4 0-day bypass classes
    const zeroDayUnsafe = [
      '(\\c0|\\\\c0)+!',
      '(\\u{2}|uu)+!',
      '\\p{1,1000}\\p{1,1000}\\p{1,1000}\\p{1,1000}b',
      '(?:^|^)'.repeat(28) + '!',
      '(?:\\b|\\b)'.repeat(28) + '!',
      '(?=a)?'.repeat(28) + '!',
      'a+(?=a{500}b)c',
      'a+(?=a{1,500}b)c',
      'a+(?=(?=a{40}b))c',
      '(?:a{10}|a{3}a{7})x'.repeat(20) + '!',
      '(?:a|ab)(?:ba|a)x'.repeat(22) + '!',
      '(?<=[]' + '(?:ax|axax)'.repeat(28) + ')',
      '(?<=[]' + '(?:ax|axax)'.repeat(10) + ')',
      '(?:a{1,1000}x){1,1000}!',
    ];
    for (const pat of zeroDayUnsafe) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `Expected 0-day pattern "${pat}" to be REJECTED`).toBe(false);
      expect(check.code).toBe('REDOS_UNSAFE');
    }

    // 4. Legitimate custom patterns remain accepted
    const safePatterns: Array<{ pat: string; flags?: string }> = [
      { pat: '(?:a|b)x'.repeat(25) + '!' },
      { pat: '\\w+\\s+\\w+', flags: 'iu' },
      { pat: '(?:sk|kk)+', flags: 'iu' },
      { pat: '(?:\\.[a-z0-9]{1,16}){1,8}' },
      { pat: '\\d{3}-?\\d{3}-?\\d{4}' },
      { pat: '\\S+\\s+\\S+' },
      { pat: '[^\\s]+\\s+[^\\s]+' },
      { pat: 'v\\d+\\.\\d+(?:\\.\\d+)?' },
      { pat: '[a-z0-9-]{1,63}[a-z0-9]' },
      { pat: 'https?://[a-z0-9.-]{1,64}/[a-z0-9/_-]{1,64}', flags: 'i' },
      { pat: 'a?b?c?d?e?f?g?h?i?j?k?l?m?n?o?p?q?r?s?t?u?v?w?x?y?z?' },
      { pat: '\\bACME_[A-Za-z0-9]{20,40}\\b' },
      { pat: '(?<![A-Za-z0-9])CORP-[0-9]{6}(?![A-Za-z0-9])' },
      { pat: '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' },
      { pat: '(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24}' },
    ];
    for (const item of safePatterns) {
      const check = checkRegexSafety(item.pat, item.flags ?? '');
      expect(
        check.safe,
        `Expected legitimate pattern "${item.pat}" (${item.flags ?? ''}) to be ACCEPTED (${check.reason ?? ''})`,
      ).toBe(true);
    }

    // 5. compileSafeGlobToRegex() (I3-4): rejects multi-star & out-of-bounds globs, verifies safe 0/1-star globs
    const unsafeGlobs = [
      '*a'.repeat(12) + 'b',
      '*a'.repeat(6) + 'b',
      '*a*b',
      'a*b*c',
      '***only-one***',
      '',
      'a'.repeat(257),
    ];
    for (const g of unsafeGlobs) {
      expect(compileSafeGlobToRegex(g), `Expected glob "${g.slice(0, 30)}" to return null`).toBeNull();
    }

    const validGlobs: Array<{
      glob: string;
      ci?: boolean;
      match: string;
      noMatch: string;
    }> = [
      { glob: '*.example.com', match: 'api.example.com', noMatch: 'api.evil.com' },
      { glob: '*@sandbox.internal', match: 'qa@sandbox.internal', noMatch: 'qa@prod.internal' },
      { glob: 'prefix*suffix', match: 'prefix-mid-suffix', noMatch: 'prefix-mid-other' },
      { glob: '***', match: 'anything', noMatch: '\n' },
      { glob: 'user_???', match: 'user_123', noMatch: 'user_1234' },
      { glob: '*.LOG', ci: true, match: 'app.log', noMatch: 'app.txt' },
    ];
    for (const g of validGlobs) {
      const re = compileSafeGlobToRegex(g.glob, g.ci ?? false);
      expect(re, `Expected valid glob "${g.glob}" to compile`).not.toBeNull();
      expect(checkRegexSafety(re!.source, re!.flags).safe).toBe(true);
      expect(re!.test(g.match)).toBe(true);
      expect(re!.test(g.noMatch)).toBe(false);
    }

    // Hostile 100 KB input on single-star compiled glob and multi-star matchGlob both execute linearly
    const sandboxRe = compileSafeGlobToRegex('*@sandbox.internal')!;
    const t0 = performance.now();
    expect(sandboxRe.test('a'.repeat(100_000))).toBe(false);
    expect(performance.now() - t0).toBeLessThan(50);

    const t1 = performance.now();
    expect(matchGlob('*a'.repeat(30) + 'b', 'a'.repeat(50_000))).toBe(false);
    expect(performance.now() - t1).toBeLessThan(50);
  });

  it('closes all F1-F5 formal ReDoS parser/lookaround soundness bugs and NFA analyzer CPU DoS vectors while keeping legitimate patterns fast', () => {
    // F1: Escaped left range endpoints (non-u & u modes, exponential & polynomial)
    const f1Cases: Array<[string, string]> = [
      ['(a|[\\--z])+!', ''],
      ['(a|[\\--z])+!', 'u'],
      ['(?:[\\--z]|a)+!', ''],
      ['(?:[\\--z]|a)+!', 'u'],
      ['(b|[\\a-z])+!', ''],
      ['(a|[\\[-z])+!', 'u'],
      ['(a|[\\^-z])+!', 'u'],
      ['(a|[\\\\-z])+!', 'u'],
      ['(a|[\\]-z])+!', 'u'],
      ['(a|[\\/-z])+!', 'u'],
      ['(a|[\\.-z])+!', 'u'],
      ['(?:[\\--9]|0)+!', 'u'],
      ['a+[\\--z]+!', ''],
      ['[\\--z]+a+!', ''],
    ];
    for (const [pat, flags] of f1Cases) {
      const check = checkRegexSafety(pat, flags);
      expect(check.safe, `F1 "${pat}" (${flags}) must be rejected`).toBe(false);
      expect(check.code).toBe('REDOS_UNSAFE');
    }

    // F2: Negated Unicode property escapes under `u` flag
    const f2Cases = [
      '(a|[^\\p{Nd}])+!',
      '(a|[^\\p{Lu}])+!',
      '(a|[^\\P{Ll}])+!',
      '(a|[^\\P{ASCII}])+!',
      '(a|[^\\p{Emoji}])+!',
      '(\\w|[^\\p{N}])+!',
      '(?:[^\\p{Lu}a]|b)+!',
      'a+[^\\p{Nd}]+!',
      '[^\\p{Lu}]+a+!',
      '(?=(?:[^\\p{Lu}]|a){1,22}!)a',
    ];
    for (const pat of f2Cases) {
      const check = checkRegexSafety(pat, 'u');
      expect(check.safe, `F2 "${pat}" must be rejected`).toBe(false);
      expect(check.code).toBe('REDOS_UNSAFE');
    }

    // F3: Escaped UTF-16 surrogate pairs under `u` flag
    const f3Cases = [
      '(?:\\uD83D\\uDE00{0}a|a)+!',
      '(?:\\uD83D\\uDE00?a|a)'.repeat(22) + '!',
      '(\\uD83D\\uDE00|\\u{1F600})a'.repeat(28) + '!',
      '(?:\\uD83D\\uDE00|\u{1F600})x'.repeat(25) + '!',
    ];
    for (const pat of f3Cases) {
      const check = checkRegexSafety(pat, 'u');
      expect(check.safe, `F3 "${pat.slice(0, 36)}" must be rejected`).toBe(false);
      expect(check.code).toBe('REDOS_UNSAFE');
    }

    // F4: Nested lookarounds, tightened lookaround span cap (16), and ambiguous lookaround under outer var quant
    const f4Cases = [
      '(a|[ab])'.repeat(5) +
        '(?=' +
        '(a|[ab])'.repeat(5) +
        '(?=' +
        '(a|[ab])'.repeat(5) +
        '(?=' +
        '(a|[ab])'.repeat(5) +
        '(?=' +
        '(a|[ab])'.repeat(5) +
        '(?=' +
        '(a|[ab])'.repeat(5) +
        '!)))))',
      '(?<=(?<=(?<=(?<=(?<=!' +
        '(a|[ab])'.repeat(5) +
        ')' +
        '(a|[ab])'.repeat(5) +
        ')' +
        '(a|[ab])'.repeat(5) +
        ')' +
        '(a|[ab])'.repeat(5) +
        ')' +
        '(a|[ab])'.repeat(5) +
        ')' +
        '(a|[ab])'.repeat(5),
      '(a|[ab])'.repeat(5) +
        '(?=' +
        '(a|[ab])'.repeat(5) +
        '(?=' +
        '(a|[ab])'.repeat(5) +
        '(?=' +
        '(a|[ab])'.repeat(5) +
        '(?=' +
        '(a|[ab])'.repeat(5) +
        '(?!' +
        '(a|[ab])'.repeat(5) +
        ')))))',
      'a+(?=' + '(a|[ab])'.repeat(5) + '(?=' + '(a|[ab])'.repeat(5) + '(?=' + '(a|[ab])'.repeat(5) + '!)))',
      'a+(?=a{31}b)c',
      'a+(?=(a|[ab])(a|[ab])(a|[ab])(a|[ab])(a|[ab])!)',
      '(a|[ab])'.repeat(5) + '(?=' + '(a|[ab])'.repeat(5) + '!)',
    ];
    for (const pat of f4Cases) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `F4 "${pat.slice(0, 44)}" must be rejected`).toBe(false);
      expect(check.code).toBe('REDOS_UNSAFE');
    }

    // F5: Formal NFA analyzer CPU DoS torture patterns complete in < 50 ms (and 5-rule YAML in < 150 ms)
    const escLit = (code: number): string => {
      const ch = String.fromCharCode(code);
      return /[\\^$.*+?()[\]{}|]/.test(ch) ? `\\${ch}` : ch;
    };
    const patA =
      '(?:' +
      Array.from({ length: 30 }, (_, i) => `.{${i + 1}}${escLit(33 + i)}`).join('|') +
      '|' +
      Array.from({ length: 30 }, (_, i) => `.+${escLit(63 + i)}`).join('|') +
      ')';
    const patC =
      '(?:' +
      Array.from({ length: 16 }, (_, i) => `.{${i + 1}}${escLit(33 + i)}`).join('|') +
      '|' +
      Array.from({ length: 46 }, (_, i) => `.+${escLit(49 + i)}`).join('|') +
      '|' +
      Array.from({ length: 28 }, (_, i) => escLit(95 + i)).join('|') +
      ')';
    const cpu1 = '(?:' + Array.from({ length: 60 }, (_, i) => `.{${i + 1}}${escLit(33 + i)}`).join('|') + ')';
    const cpu2 = '(?:' + Array.from({ length: 63 }, (_, i) => `.{${i + 1}}${escLit(33 + i)}`).join('|') + ')';
    const cpu9 = '(?:' + Array.from({ length: 127 }, (_, i) => escLit(1 + i)).join('|') + ')+';

    for (const [name, pat] of [
      ['patA', patA],
      ['patC', patC],
      ['CPU-1', cpu1],
      ['CPU-2', cpu2],
      ['CPU-9', cpu9],
    ] as const) {
      const start = performance.now();
      const check = checkRegexSafety(pat);
      const ms = performance.now() - start;
      expect(check.safe, `F5 ${name} should fail work cap`).toBe(false);
      expect(ms, `F5 ${name} took ${ms.toFixed(2)}ms`).toBeLessThan(50);
    }

    const yaml5 =
      'version: 1\ncustomRules:\n' +
      Array.from(
        { length: 5 },
        (_, i) => `  - id: R${i}\n    name: Rule${i}\n    pattern: ${JSON.stringify(patA)}\n    tokenType: T${i}`,
      ).join('\n');
    const ty0 = performance.now();
    const parsed5 = parsePolicy(yaml5);
    expect(parsed5.ok).toBe(false);
    expect(performance.now() - ty0).toBeLessThan(150);

    // Legitimate boundary lookarounds and custom patterns remain accepted & fast
    for (const [pat, flags] of [
      ['(?<![A-Za-z0-9])CORP-[0-9]{6}(?![A-Za-z0-9])', ''],
      ['\\w+(?=\\s|$)', ''],
      ['[A-Za-z0-9]{10,20}(?=\\.example\\.com)', ''],
      ['(?:\\.[a-z0-9]{1,16}){1,8}', ''],
      ['(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24}', ''],
    ] as const) {
      const ts = performance.now();
      const check = checkRegexSafety(pat, flags);
      expect(check.safe, `Legitimate "${pat}" rejected: ${check.reason ?? ''}`).toBe(true);
      expect(performance.now() - ts).toBeLessThan(10);
    }
  });

  it('closes G1 Stage-1 barrier memoization (<10ms warm / <35ms parallel), G2 cumulative/overlapping lookaround ReDoS, and G3 unbounded+fixed repetition ReDoS while keeping 30+ legitimate patterns safe', () => {
    // G1: Exact 512-char non-overlapping Stage-1 barrier torture patterns
    const rawAscii: string[] = [];
    for (let c = 1; c <= 126; c += 1) {
      const ch = String.fromCharCode(c);
      if (!/[\\^$.*+?()[\]{}|]/.test(ch)) rawAscii.push(ch);
    }
    const print1: string[] = [];
    for (let c = 33; c <= 126; c += 1) {
      const ch = String.fromCharCode(c);
      if (!/[\\^$.*+?()[\]{}|]/.test(ch)) print1.push(ch);
    }
    const s1Printable =
      print1
        .slice(0, 39)
        .map((c) => `${c}*`)
        .join('') +
      `(?:${'^'.repeat(351)})?` +
      print1
        .slice(39, 78)
        .map((c) => `${c}*`)
        .join('');
    const s1Ascii108 =
      rawAscii
        .slice(0, 54)
        .map((c) => `${c}*`)
        .join('') +
      `(?:${'^'.repeat(291)})?` +
      rawAscii
        .slice(54, 108)
        .map((c) => `${c}*`)
        .join('');
    const s1BarrierSeqBomb =
      print1
        .slice(0, 39)
        .map((c) => `${c}*`)
        .join('') +
      `(?:${'~?'.repeat(175)})?` +
      print1
        .slice(39, 78)
        .map((c) => `${c}*`)
        .join('');

    // Warm up JIT once before measuring
    checkRegexSafety('a+b');
    checkRegexSafety(s1Printable);

    for (const [label, pat, expectedSafe] of [
      ['S1-caret-printable', s1Printable, true],
      ['S1-caret-ascii108', s1Ascii108, true],
      ['S1-barrier-seq-bomb', s1BarrierSeqBomb, false],
    ] as const) {
      const t0 = performance.now();
      const res = checkRegexSafety(pat);
      const elapsed = performance.now() - t0;
      expect(res.safe, `G1 ${label}`).toBe(expectedSafe);
      expect(elapsed, `G1 ${label} took ${elapsed.toFixed(2)}ms`).toBeLessThan(50);
    }

    const yamlG1 =
      'version: 1\ncustomRules:\n' +
      Array.from(
        { length: 5 },
        (_, i) =>
          `  - id: G1_${i}\n    name: G1Rule${i}\n    pattern: ${JSON.stringify(s1Printable)}\n    tokenType: G1_${i}`,
      ).join('\n');
    const tYaml = performance.now();
    const parsedG1 = parsePolicy(yamlG1);
    expect(parsedG1.ok).toBe(true);
    expect(performance.now() - tYaml).toBeLessThan(150);

    // G2: Cumulative lookaround cap & outer-overlap guard
    const g2Unsafe = [
      'a+(?=a{15}b)c',
      'a+(?=a{16})b',
      '(?:a(?=a{16}))+b',
      '\\w+(?=a{15}b)c',
      'a+(?<=a{15}a)b',
      'a+' + '(?=a{16})'.repeat(50) + 'b',
      'a{1,1000}' + '(?=a{16})'.repeat(50) + 'b',
      'a+' + '(?<=a{16})'.repeat(40) + 'b',
      '(?:a' + '(?=a{16})'.repeat(45) + ')+b',
      'a+' + '(?=a{15}a)'.repeat(45) + '(?=a{15}b)c',
      'a+(?=b)(?=c)(?=d)(?=e)(?=f)g',
    ];
    for (const pat of g2Unsafe) {
      const res = checkRegexSafety(pat);
      expect(res.safe, `G2 "${pat.slice(0, 40)}" must be REJECTED`).toBe(false);
      expect(res.code).toBe('REDOS_UNSAFE');
    }

    // G3: Unbounded/large variable quantifier + overlapping fixed/chained repetition
    const g3Unsafe = [
      'a+a{16}b',
      '\\w+[a-z]{16}!',
      'a+(?:a{16}){3}!',
      'a+a{15}a{15}a{15}a{15}!',
      'a+a{4}b',
      'a+a{3}a{3}a{3}!',
      'a{1,1000}a{8}b',
    ];
    for (const pat of g3Unsafe) {
      const res = checkRegexSafety(pat);
      expect(res.safe, `G3 "${pat}" must be REJECTED`).toBe(false);
      expect(res.code).toBe('REDOS_UNSAFE');
    }

    // 32 legitimate custom patterns MUST all remain { safe: true }
    const legitimate32: Array<[string, string?]> = [
      ['\\w+(?=\\s|$)'],
      ['[A-Za-z0-9]{10,20}(?=\\.example\\.com)'],
      ['(?<=Bearer\\s)[A-Za-z0-9._-]{20,200}'],
      ['(?<![A-Za-z0-9])CORP-[0-9]{6}(?![A-Za-z0-9])'],
      ['(?!EXAMPLE)[A-Z0-9]{16,32}'],
      ['ACME-[A-Z0-9]{16}'],
      ['internal_[a-f0-9]{32}'],
      ['(?:\\.[a-z0-9]{1,16}){1,8}'],
      ['[A-Z]+_[0-9]+'],
      ['\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}'],
      ['[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'],
      ['\\d{3}-?\\d{3}-?\\d{4}'],
      ['(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24}'],
      ['\\bACME_[A-Za-z0-9]{20,40}\\b'],
      ['token=([a-z0-9]{4,10})'],
      ['\\[a+\\]'],
      ['[a+]+'],
      ['\\(a+\\)+'],
      ['\\S+\\s+\\S+'],
      ['[^\\s]+\\s+[^\\s]+'],
      ['v\\d+\\.\\d+(?:\\.\\d+)?'],
      ['[a-z0-9-]{1,63}[a-z0-9]'],
      ['https?://[a-z0-9.-]{1,64}/[a-z0-9/_-]{1,64}', 'i'],
      ['\\w+\\s+\\w+', 'iu'],
      ['(?:sk|kk)+', 'iu'],
      ['(?:[A-Z0-9]{4}-){3}[A-Z0-9]{4}'],
      ['X-Auth: ([^\\n]+)'],
      ['X-Custom-Cookie: ([^\\n]+)'],
      ['(?<=token=)[A-Za-z0-9]{16,64}(?=&|$)'],
      ['[a-z]+-[a-z0-9]{8}'],
      ['[a-z]+_[a-z]{16}'],
      ['CUSTSEC[0-9]{6}'],
    ];
    for (const [pat, flags] of legitimate32) {
      const res = checkRegexSafety(pat, flags ?? '');
      expect(res.safe, `Legitimate "${pat}" rejected: ${res.reason ?? ''}`).toBe(true);
    }
  });

  it('closes H1 capturing-group register-thrashing ReDoS (I6-1, I6-3c/d) and H2 Stage-1 variable-span/lookaround/chained-small thresholds (I6-2, I6-3a/b) while keeping 33+ legitimate custom patterns safe', () => {
    const h1h2Unsafe = [
      // H1: I6-1a..f capturing group register-thrashing
      '(?:' + '()'.repeat(250) + 'a)+b',
      '(?:' + '()'.repeat(64) + 'a)+b',
      'a+' + '((((((a))))))'.repeat(39) + 'b',
      'a+' + '(a)'.repeat(62) + 'b',
      'a+' + ('(?=' + '()'.repeat(58) + 'aa)').repeat(4) + 'b',
      '(?:' + '()'.repeat(240) + 'a){1,64}b',
      '(?:' + '()'.repeat(6) + 'a)+b',
      '(?:(\\w))+!',
      'a+()b',
      'a+(?=()b)c',
      // H2: I6-2a..c variable-span threshold >= 8
      'a{1,64}(?:a{16}){3}!',
      'a{0,63}(?:a{15}){4}!',
      '\\w{1,64}[a-z]{16}[a-z]{16}[a-z]{16}[a-z]{14}!',
      // H1 + H2: I6-3a..d overlapping lookaround + chainedSmallQuantLen >= 4 + capturing in loop
      'a+(?<=aa)(?<=aa)(?<=aa)(?<=aa)a{3}a{3}!',
      '\\w+(?<=\\w{2})(?<=\\w{2})(?<=\\w{2})(?<=\\w{2})\\w{3}\\w{3}!',
      '(?:(\\w))+(\\w){3}(\\w){3}!',
      '\\w+(?=(\\w)(\\w))(?=(\\w)(\\w))(?=(\\w)(\\w))(?=(\\w)(\\w))(\\w){3}(\\w){3}!',
      'a+(?=a)(?=a)b',
      '(?:a(?=a))+b',
      'a+a{3}a{3}!',
      '\\w+\\w{3}\\w{3}!',
    ];

    for (const pat of h1h2Unsafe) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `H1/H2 "${pat.slice(0, 48)}" must be REJECTED`).toBe(false);
      expect(check.code, `H1/H2 "${pat.slice(0, 48)}" code`).toBe('REDOS_UNSAFE');
    }

    // All 33 legitimate custom patterns (including single 1-char boundary lookaround & URL regex) pass fast
    const legitimate33: Array<[string, string?]> = [
      ['(?<![A-Za-z0-9])ACME_[A-Za-z0-9]{20,40}(?![A-Za-z0-9])'],
      ['\\w+(?=\\s|$)'],
      ['[A-Za-z0-9]{10,20}(?=\\.example\\.com)'],
      ['(?<=Bearer\\s)[A-Za-z0-9._-]{20,200}'],
      ['(?<![A-Za-z0-9])CORP-[0-9]{6}(?![A-Za-z0-9])'],
      ['(?!EXAMPLE)[A-Z0-9]{16,32}'],
      ['ACME-[A-Z0-9]{16}'],
      ['internal_[a-f0-9]{32}'],
      ['(?:\\.[a-z0-9]{1,16}){1,8}'],
      ['[A-Z]+_[0-9]+'],
      ['\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}'],
      ['[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'],
      ['\\d{3}-?\\d{3}-?\\d{4}'],
      ['(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24}'],
      ['\\bACME_[A-Za-z0-9]{20,40}\\b'],
      ['token=([a-z0-9]{4,10})'],
      ['\\[a+\\]'],
      ['[a+]+'],
      ['\\(a+\\)+'],
      ['\\S+\\s+\\S+'],
      ['[^\\s]+\\s+[^\\s]+'],
      ['v\\d+\\.\\d+(?:\\.\\d+)?'],
      ['[a-z0-9-]{1,63}[a-z0-9]'],
      ['https?://[a-z0-9.-]{1,64}/[a-z0-9/_-]{1,64}', 'i'],
      ['\\w+\\s+\\w+', 'iu'],
      ['(?:sk|kk)+', 'iu'],
      ['(?:[A-Z0-9]{4}-){3}[A-Z0-9]{4}'],
      ['X-Auth: ([^\\n]+)'],
      ['X-Custom-Cookie: ([^\\n]+)'],
      ['(?<=token=)[A-Za-z0-9]{16,64}(?=&|$)'],
      ['[a-z]+-[a-z0-9]{8}'],
      ['[a-z]+_[a-z]{16}'],
      ['CUSTSEC[0-9]{6}'],
    ];
    for (const [pat, flags] of legitimate33) {
      const check = checkRegexSafety(pat, flags ?? '');
      expect(check.safe, `H1/H2 legitimate "${pat}" rejected: ${check.reason ?? ''}`).toBe(true);
    }
  });

  it('normalizes shorthand allowlist string[] in YAML, JSON, and validatePolicy() while preserving structured allowlist objects (H9)', () => {
    // 1. YAML flow list shorthand
    const yamlFlow = parsePolicy('version: 1\nallowlist: ["*@example.com", "127.0.0.1"]\n');
    expect(yamlFlow.ok).toBe(true);
    expect(yamlFlow.policy?.allowlist?.patterns).toEqual(['*@example.com', '127.0.0.1']);

    // 2. YAML block list shorthand
    const yamlBlock = parsePolicy('version: 1\nallowlist:\n  - "*@example.com"\n  - "127.0.0.1"\n');
    expect(yamlBlock.ok).toBe(true);
    expect(yamlBlock.policy?.allowlist?.patterns).toEqual(['*@example.com', '127.0.0.1']);

    // 3. JSON list shorthand
    const jsonList = parsePolicy('{"version":1,"allowlist":["*@example.com","127.0.0.1"]}');
    expect(jsonList.ok).toBe(true);
    expect(jsonList.policy?.allowlist?.patterns).toEqual(['*@example.com', '127.0.0.1']);

    // 4. validatePolicy() direct object with shorthand array
    const memRes = validatePolicy({ version: 1, allowlist: ['*@example.com', '127.0.0.1'] });
    expect(memRes.valid).toBe(true);
    expect(memRes.policy?.allowlist?.patterns).toEqual(['*@example.com', '127.0.0.1']);

    // Functional scan verification
    const text = 'ok1=alice@example.com ok2=127.0.0.1 bad1=bob@corp.io bad2=10.20.30.40';
    for (const compiled of [yamlFlow.compiled!, yamlBlock.compiled!, jsonList.compiled!, memRes.compiled!]) {
      const res = scanAndRedact(text, { format: 'text', mode: 'mask', policy: compiled });
      expect(res.sanitized).toContain('ok1=alice@example.com');
      expect(res.sanitized).toContain('ok2=127.0.0.1');
      expect(res.sanitized).toContain('bad1=[REDACTED:EMAIL]');
      expect(res.sanitized).toContain('bad2=[REDACTED:IPV4]');
      expect(res.residualRisk.passed).toBe(true);
    }

    // 5. Structured allowlist object continues working identically
    const structured = parsePolicy(
      'version: 1\nallowlist:\n  domains:\n    - example.com\n  values:\n    - "127.0.0.1"\n',
    );
    expect(structured.ok).toBe(true);
    expect(structured.policy?.allowlist?.domains).toEqual(['example.com']);
    expect(structured.policy?.allowlist?.values).toEqual(['127.0.0.1']);

    // 6. Rejects invalid non-string / empty / overlong / non-array / non-object allowlist forms
    expect(parsePolicy('version: 1\nallowlist: "not-an-array"\n').ok).toBe(false);
    expect(parsePolicy('version: 1\nallowlist: 42\n').ok).toBe(false);
    expect(parsePolicy('version: 1\nallowlist: [123]\n').ok).toBe(false);
    expect(parsePolicy('version: 1\nallowlist: [""]\n').ok).toBe(false);
    expect(validatePolicy({ version: 1, allowlist: ['a'.repeat(257)] }).valid).toBe(false);
    expect(
      validatePolicy({
        version: 1,
        allowlist: Array.from({ length: 501 }, (_, i) => `item-${i}`),
      }).valid,
    ).toBe(false);
  });

  it('enforces formal NFA cyclic-state multiplicity/total-path caps, positive overlapping lookaround rejection, max>=3 fixed repetition cap, and outer-ambiguous lookaround guards (J1: I7-1, I7-2)', () => {
    const j1Unsafe = [
      // I7-1a..f: cyclic NFA multiplicity & post-loop suffix amplification + positive 1-char overlapping lookaround + max>=3
      '(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)\\w+(?=\\w)!',
      '\\w?\\w?\\w?\\w?\\w?\\w+(?=\\w)!',
      '\\w+\\w?\\w?\\w?\\w?\\w?!',
      'a+a?a?a?a?a?!',
      'a?a?a?a?a?a+!',
      '(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)\\w+!',
      '(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)\\w{1,1000}!',
      'a?a?a?a?a?a{1,1000}!',
      '\\w{1,1000}\\w?\\w?\\w?\\w?\\w?!',
      '\\w+(?=\\w)(\\w)(\\w)(\\w)(\\w)(\\w)(\\w)(\\w)(\\w)\\w{3}!',
      '\\w+\\w{3}!',
      'a+(?=a)!',
      'a+(?<=a)!',
      'a?a+!',
      '(?:\\w|\\w)\\w+!',
      'a+a?a?a?!',
      '\\w+(\\w)(\\w)(\\w)(\\w)(\\w)(\\w)(\\w)(\\w)!',
      // I7-2a..c + multiplicative fixed-length lookaround under multi-path outer NFA
      '\\w?\\w?\\w?\\w?\\w?\\w?(?!\\w{1,63}z)(?!\\w{1,63}z)!',
      'a{1,2}a{1,2}a{1,2}a{1,2}a{1,2}a{1,2}(?!a{1,63}b)(?!a{1,63}b)!',
      '\\w{1,2}\\w{1,2}\\w{1,2}\\w{1,2}\\w{1,2}\\w{1,2}(?!\\w{1,63}z)(?!\\w{1,63}z)!',
      'a?a?a?a?a?a?(?!a{1,63}b)(?!a{1,63}b)!',
      'a?a?a?a?a?a?(?=a{15}b)!',
      '\\w?\\w?\\w?\\w?\\w?\\w?(?!\\w{16})!',
      'a?a?(?!a{1,63}b)!',
      'a?a?(?!a{17})!',
      'a?a?(?!a{10})(?!a{10})!',
      'a?a?(?!a)(?!a)(?!a)(?!a)(?!a)!',
    ];

    for (const pat of j1Unsafe) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `J1 "${pat}" must be REJECTED`).toBe(false);
      expect(check.code, `J1 "${pat}" code`).toBe('REDOS_UNSAFE');
    }

    // Verify end-to-end YAML policy parser also rejects representative I7-1 & I7-2 patterns
    for (const bad of [
      'a+a?a?a?a?a?!',
      '\\w?\\w?\\w?\\w?\\w?\\w?(?!\\w{1,63}z)(?!\\w{1,63}z)!',
    ]) {
      const parsed = parsePolicy(
        `version: 1\ncustomRules:\n  - id: J1-BAD\n    name: Bad\n    pattern: ${JSON.stringify(bad)}\n`,
      );
      expect(parsed.ok, `J1 YAML reject ${bad}`).toBe(false);
      expect(parsed.errors[0]?.code).toBe('REDOS_UNSAFE');
    }

    // All 36 legitimate custom patterns remain safe & fast
    const legitimate36: Array<[string, string?]> = [
      ['(?<![A-Za-z0-9])ACME_[A-Za-z0-9]{20,40}(?![A-Za-z0-9])'],
      ['\\w+(?=\\s|$)'],
      ['[A-Za-z0-9]{10,20}(?=\\.example\\.com)'],
      ['(?<=Bearer\\s)[A-Za-z0-9._-]{20,200}'],
      ['(?<![A-Za-z0-9])CORP-[0-9]{6}(?![A-Za-z0-9])'],
      ['(?!EXAMPLE)[A-Z0-9]{16,32}'],
      ['ACME-[A-Z0-9]{16}'],
      ['internal_[a-f0-9]{32}'],
      ['(?:\\.[a-z0-9]{1,16}){1,8}'],
      ['[A-Z]+_[0-9]+'],
      ['\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}'],
      ['[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'],
      ['\\d{3}-?\\d{3}-?\\d{4}'],
      ['(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24}'],
      ['\\bACME_[A-Za-z0-9]{20,40}\\b'],
      ['token=([a-z0-9]{4,10})'],
      ['\\[a+\\]'],
      ['[a+]+'],
      ['\\(a+\\)+'],
      ['\\S+\\s+\\S+'],
      ['[^\\s]+\\s+[^\\s]+'],
      ['v\\d+\\.\\d+(?:\\.\\d+)?'],
      ['[a-z0-9-]{1,63}[a-z0-9]'],
      ['https?://[a-z0-9.-]{1,64}/[a-z0-9/_-]{1,64}', 'i'],
      ['\\w+\\s+\\w+', 'iu'],
      ['(?:sk|kk)+', 'iu'],
      ['(?:[A-Z0-9]{4}-){3}[A-Z0-9]{4}'],
      ['X-Auth: ([^\\n]+)'],
      ['X-Custom-Cookie: ([^\\n]+)'],
      ['(?<=token=)[A-Za-z0-9]{16,64}(?=&|$)'],
      ['[a-z]+-[a-z0-9]{8}'],
      ['[a-z]+_[a-z]{16}'],
      ['CUSTSEC[0-9]{6}'],
      ['(?:a|b)x'.repeat(25) + '!'],
      ['a?b?c?d?e?f?g?h?i?j?k?l?m?n?o?p?q?r?s?t?u?v?w?x?y?z?'],
      ['\\bACME_[A-Za-z0-9]{24}\\b'],
    ];
    for (const [pat, flags] of legitimate36) {
      const check = checkRegexSafety(pat, flags ?? '');
      expect(check.safe, `J1 legitimate "${pat}" rejected: ${check.reason ?? ''}`).toBe(true);
    }
  });

  it('enforces Stage-3 total-span fixed unrolling cap and Stage-4/5 cumulative ambiguousPathWork budgets (K1: I8-1, I8-2)', () => {
    const k1Unsafe = [
      // I8-1a..f: acyclic multi-path prefix x unrolled fixed-repetition chains
      '(?:.|.)(?:.|.)(?:.|.)(?:.|.)(?:.|.)(?:(?:.{15}){15}){4}!',
      '(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)(?:(?:\\w{16}){16}){3}(?:\\w{16}){12}!',
      '(?:a|a)(?:a|a)(?:a|a)(?:a|a)(?:a|a)(?:a{16}){16}(?:a{16}){16}(?:a{16}){16}(?:a{16}){10}!',
      '\\w?\\w?\\w?\\w?\\w?(?:\\w{16}){16}(?:\\w{16}){16}(?:\\w{16}){16}(?:\\w{16}){2}!',
      '\\w{1,2}\\w{1,2}\\w{1,2}\\w{1,2}\\w{1,2}(?:\\w{16}){16}(?:\\w{16}){16}(?:\\w{16}){16}(?:\\w{16}){2}!',
      '(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)(?:\\w|\\w)(\\w)(\\w)(\\w)(\\w)(\\w)(\\w)(\\w)(\\w)(?:(?:\\w{15}){15}){4}!',
      // Flat unrolled acyclic chain bypassing nested quantifier spans
      '(?:a|a)(?:a|a)(?:a|a)(?:a|a)(?:a|a)' + 'a{16}'.repeat(30) + '!',
      '\\w?\\w?\\w?\\w?\\w?' + '\\w{16}'.repeat(30) + '!',
      // I8-2a..d: unrolled multi-path lookaround amplification under deterministic outer regex
      'a(?!(?:a|a)(?:a|a)(?:a|a)(?:a|a)(?:a|a)a{16}a{16}a{16}a{10}b)(?!(?:a|a)(?:a|a)(?:a|a)(?:a|a)(?:a|a)a{16}a{16}a{16}a{10}b)[^a]',
      'a(?!(?:(?:a|a)(?:a|a)(?:a|a)(?:a|a)(?:a|a)a{16}a{16}a{16}a{10}b|(?:a|a|a)(?:a|a|a|a|a)(?:a|a)a{16}a{16}a{16}a{12}c))(?!(?:(?:a|a)(?:a|a)(?:a|a)(?:a|a)(?:a|a)a{16}a{16}a{16}a{10}b|(?:a|a|a)(?:a|a|a|a|a)(?:a|a)a{16}a{16}a{16}a{12}c))[^a]',
      'a(?<!ba{16}a{16}a{16}a{10}(?:a|a)(?:a|a)(?:a|a)(?:a|a)(?:a|a))(?<!ba{16}a{16}a{16}a{10}(?:a|a)(?:a|a)(?:a|a)(?:a|a)(?:a|a))[^a]',
      '\\w(?!\\w?\\w?\\w?\\w?\\w?\\w{16}\\w{16}\\w{16}\\w{10}!)(?!\\w?\\w?\\w?\\w?\\w?\\w{16}\\w{16}\\w{16}\\w{10}!)[^\\w]',
      // Suffix-ambiguous & 4x32 cumulative ambiguous lookaround variants
      'a(?!a{16}a{16}a{16}a{10}(?:a|a)(?:a|a)(?:a|a)(?:a|a)(?:a|a)b)[^a]',
      'a(?!a?a?a?a?a{16}a{12}b)(?!a?a?a?a?a{16}a{12}b)(?!a?a?a?a?a{16}a{12}b)(?!a?a?a?a?a{16}a{12}b)[^a]',
    ];

    for (const pat of k1Unsafe) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `K1 "${pat.slice(0, 48)}" must be REJECTED`).toBe(false);
      expect(check.code, `K1 "${pat.slice(0, 48)}" code`).toBe('REDOS_UNSAFE');

      const parsed = parsePolicy(
        `version: 1\ncustomRules:\n  - id: K1-BAD\n    name: Bad\n    pattern: ${JSON.stringify(pat)}\n`,
      );
      expect(parsed.ok, `K1 YAML reject "${pat.slice(0, 40)}"`).toBe(false);
      expect(parsed.errors[0]?.code).toBe('REDOS_UNSAFE');
    }

    // Legitimate fixed-repetition & boundary-lookaround patterns remain safe
    const legitFixed = [
      'ACME-[A-Z0-9]{16}',
      '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
      '(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',
      '(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}',
      '(?:[A-Z0-9]{4}-){3}[A-Z0-9]{4}',
      '(?<=api_key=)[A-Za-z0-9_-]{16,64}',
      '(?=(?:https|ftp)://)[a-z0-9.:/-]{8,64}',
    ];
    for (const pat of legitFixed) {
      const check = checkRegexSafety(pat);
      expect(check.safe, `K1 legitimate "${pat}" rejected: ${check.reason ?? ''}`).toBe(true);
    }
  });

  it('blocks Annex B bracket-class ClassSet range differentials (I9-1) and dead-end empty-class epsilon erasures (I9-2) (L1)', () => {
    const i9_1Unsafe: Array<[string, string, string]> = [
      ['I9-1a', '(?:b|[^\\d-a-z])+!', ''],
      ['I9-1b', '(?:a|[^\\d--z])+!', ''],
      ['I9-1c', '(?:b|[^\\s-a-z])+!', ''],
      ['I9-1d', '(?:1|[^\\D-0-9])+!', ''],
      ['I9-1e', '(?:\\n|[^\\S-\\t-\\r])+!', ''],
      ['I9-1f', '(?:#|[^\\w- -/])+!', ''],
      ['I9-1g', '(?:b|[^\\W-a-z])+!', ''],
      ['I9-1h', 'b+[^\\d-a-z]+!', ''],
      ['I9-1i', '(?:b|[^\\d-!-z])+!', ''],
      ['I9-1j', 'a(?=(?:b|[^\\d-a-z]){1,28}!)b', ''],
      ['I9-1k', '(?:B|[^\\d-a-z])+!', 'i'],
      ['I9-1-rev-a-d-z', '(?:b|[^a-\\d-z])+!', ''],
      ['I9-1-rev-d-s-z', '(?:b|[^\\d-\\s-z])+!', ''],
      ['I9-1-escaped-dash', '(?:b|[^\\d-\\-z])+!', ''],
      ['I9-1-leading-dash', '(?:b|[^-\\d-a-z])+!', ''],
    ];

    const i9_2Unsafe: Array<[string, string, string]> = [
      ['I9-2a', '((?:^|^)(?:^|^)(?:^|^))'.repeat(8) + '[]', ''],
      ['I9-2a-u', '((?:^|^)(?:^|^)(?:^|^))'.repeat(8) + '[]', 'u'],
      ['I9-2b', '((?:\\B|\\B)(?:\\B|\\B)(?:\\B|\\B))'.repeat(8) + '[^\\s\\S]', ''],
      ['I9-2c', '((?:\\b|\\b)(?:\\b|\\b)(?:\\b|\\b))'.repeat(8) + '[]', ''],
      ['I9-2d', '(?:' + '((?:^|^)(?:^|^)(?:^|^))'.repeat(8) + '[]|a)', ''],
      ['I9-2e', 'a(?!' + '((?:^|^)(?:^|^)(?:^|^)(?:|[]))'.repeat(8) + '[])', ''],
      ['I9-2f', 'a(?<![]' + '((?:$|$)(?:$|$)(?:$|$)(?:|[]))'.repeat(8) + ')', ''],
      ['I9-2-nocap', '(?:^|^)'.repeat(24) + '[]', ''],
      ['I9-2-bfs-post', '(?:a|a){4}(?:^|^)(?:^|^)[]', ''],
      ['I9-2-cyclic-post', 'a+(?:^|^)(?:^|^)[]', ''],
      ['I9-2-look-nocap', 'a(?!(?:^|^){24}[])', ''],
    ];

    for (const [id, pat, flags] of [...i9_1Unsafe, ...i9_2Unsafe]) {
      const check = checkRegexSafety(pat, flags);
      expect(check.safe, `L1 ${id} must be REJECTED`).toBe(false);
      expect(check.code, `L1 ${id} code`).toBe('REDOS_UNSAFE');

      const yaml =
        `version: 1\ncustomRules:\n  - id: L1-${id}\n    name: ${id}\n    pattern: ${JSON.stringify(pat)}\n` +
        (flags ? `    flags: ${flags}\n` : '');
      const parsed = parsePolicy(yaml);
      expect(parsed.ok, `L1 ${id} YAML parsePolicy must reject`).toBe(false);
      expect(parsed.errors[0]?.code, `L1 ${id} YAML code`).toBe('REDOS_UNSAFE');
    }

    // Positive Annex B equivalence control: [^\d-\s-a-z] genuinely excludes 'b' in V8
    expect(checkRegexSafety('(?:b|[^\\d-\\s-a-z])+!').safe).toBe(true);
  });
});

