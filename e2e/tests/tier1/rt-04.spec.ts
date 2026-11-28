import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import {
  SYNTHETIC_JWT,
  SYNTHETIC_JWT_CLAIMS,
  SYNTHETIC_SECRETS,
  SYNTHETIC_SECRET_TIER_A,
} from '../../helpers/data-fixtures';

test.describe('RT-04 Tier 1 — 55+ Provider Secret Fingerprinter + JWT Decoder', () => {
  test('[RT-04] T1-1 Detects cloud & VCS provider secrets (AWS AKIA, GitHub ghp_/github_pat_, Google AIza, Slack xoxb-)', async ({
    page,
  }) => {
    const secrets = [
      SYNTHETIC_SECRET_TIER_A.awsAccessKeyId,
      SYNTHETIC_SECRET_TIER_A.awsTempKeyId,
      SYNTHETIC_SECRET_TIER_A.githubPat,
      SYNTHETIC_SECRET_TIER_A.githubFineGrained,
      SYNTHETIC_SECRET_TIER_A.googleApiKey,
      SYNTHETIC_SECRET_TIER_A.slackBot,
    ];
    const doc = [
      `AWS_ACCESS_KEY_ID=${secrets[0]}`,
      `AWS_TEMP_KEY_ID=${secrets[1]}`,
      `GITHUB_PAT=${secrets[2]}`,
      `GITHUB_FINE_PAT=${secrets[3]}`,
      `GOOGLE_API_KEY=${secrets[4]}`,
      `SLACK_BOT_TOKEN=${secrets[5]}`,
      'MARKER_RT04_T1_1',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await rtInput.fill(doc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('MARKER_RT04_T1_1') &&
          secrets.every((s) => !text.includes(s))
        );
      })
      .toBe(true);

    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('cloud-vcs.env', doc);
      const outPath = ws.resolve('clean-cloud-vcs.env');
      const res = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--out',
        outPath,
        '--fail-on',
        'high',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(1);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.length).toBeGreaterThanOrEqual(6);
      expect(
        findings.filter((f) => ['critical', 'high'].includes(f.severity))
          .length,
      ).toBeGreaterThanOrEqual(5);

      const cleanText = await ws.readFile('clean-cloud-vcs.env');
      for (const s of secrets) {
        expect(res.stdout).not.toContain(s);
        expect(cleanText).not.toContain(s);
      }
    }, 'rt04-t1-1-');
  });

  test('[RT-04] T1-2 Detects payment, AI & SaaS secrets (Stripe sk_live_, OpenAI sk-, Anthropic sk-ant-, SendGrid SG., Twilio SK, npm_, pypi-)', async ({
    page,
  }) => {
    const secrets = [
      SYNTHETIC_SECRET_TIER_A.stripeLive,
      SYNTHETIC_SECRET_TIER_A.stripeWebhook,
      SYNTHETIC_SECRET_TIER_A.openaiProj,
      SYNTHETIC_SECRET_TIER_A.anthropicKey,
      SYNTHETIC_SECRET_TIER_A.sendgrid,
      SYNTHETIC_SECRET_TIER_A.twilioApiKey,
      SYNTHETIC_SECRET_TIER_A.npmToken,
      SYNTHETIC_SECRET_TIER_A.pypiToken,
    ];
    const doc = [
      `STRIPE_LIVE=${secrets[0]}`,
      `STRIPE_WHSEC=${secrets[1]}`,
      `OPENAI_KEY=${secrets[2]}`,
      `ANTHROPIC_KEY=${secrets[3]}`,
      `SENDGRID_KEY=${secrets[4]}`,
      `TWILIO_API_KEY=${secrets[5]}`,
      `NPM_TOKEN=${secrets[6]}`,
      `PYPI_TOKEN=${secrets[7]}`,
      'MARKER_RT04_T1_2',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await rtInput.fill(doc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('MARKER_RT04_T1_2') &&
          secrets.every((s) => !text.includes(s))
        );
      })
      .toBe(true);

    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('saas-ai.env', doc);
      const outPath = ws.resolve('clean.env');
      const res = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--out',
        outPath,
        '--fail-on',
        'high',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(1);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.length).toBeGreaterThanOrEqual(8);

      const cleanText = await ws.readFile('clean.env');
      for (const s of secrets) {
        expect(res.stdout).not.toContain(s);
        expect(cleanText).not.toContain(s);
      }
    }, 'rt04-t1-2-');
  });

  test('[RT-04] T1-3 Detects multi-line PEM/OpenSSH private keys and credentialed DB URIs (postgres://, mongodb+srv://, redis://)', async ({
    page,
  }) => {
    const doc = [
      'BEFORE_BLOCK',
      SYNTHETIC_SECRET_TIER_A.pemPrivateKey,
      SYNTHETIC_SECRET_TIER_A.opensshPrivateKey,
      `POSTGRES_URL=${SYNTHETIC_SECRET_TIER_A.postgresUri}`,
      `MONGO_URL=${SYNTHETIC_SECRET_TIER_A.mongoUri}`,
      `REDIS_URL=${SYNTHETIC_SECRET_TIER_A.redisUri}`,
      `MYSQL_URL=${SYNTHETIC_SECRET_TIER_A.mysqlUri}`,
      'AFTER_BLOCK',
    ].join('\n');

    const forbiddenMaterial = [
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC9kM4vQ7wR2nX8',
      'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz',
      'k9XmP2vQ7rT4wZ8',
      'm7N3pQ9vW2xK5zR',
      'z8B4cF6jH1yL5dG',
      'qR4tY8uI2oP6aS9',
    ];

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('BEFORE_BLOCK') &&
          text.includes('AFTER_BLOCK') &&
          forbiddenMaterial.every((m) => !text.includes(m))
        );
      })
      .toBe(true);

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('keys-and-db.txt', doc);
      const outPath = ws.resolve('clean.txt');
      const res = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--out',
        outPath,
        '--fail-on',
        'high',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(1);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.length).toBeGreaterThanOrEqual(6);

      const cleanText = await ws.readFile('clean.txt');
      expect(cleanText).toContain('BEFORE_BLOCK');
      expect(cleanText).toContain('AFTER_BLOCK');
      for (const secret of forbiddenMaterial) {
        expect(res.stdout).not.toContain(secret);
        expect(cleanText).not.toContain(secret);
      }
    }, 'rt04-t1-3-');
  });

  test('[RT-04] T1-4 Decodes 3-part JWTs redacting signature & sensitive claims while displaying safe alg/exp metadata', async ({
    page,
  }) => {
    const jwtParts = SYNTHETIC_JWT.split('.');
    expect(jwtParts).toHaveLength(3);
    const jwtPayload = jwtParts[1] ?? '';
    const jwtSig = jwtParts[2] ?? '';
    expect(jwtPayload.length).toBeGreaterThan(10);
    expect(jwtSig.length).toBeGreaterThan(10);

    const decodedMetaRegex = /\bHS256\b|1893456000|2030-01-01/i;
    const forbiddenJwtMaterial = [
      SYNTHETIC_JWT,
      jwtPayload,
      jwtSig,
      SYNTHETIC_JWT_CLAIMS.email,
      SYNTHETIC_JWT_CLAIMS.sub,
    ] as const;

    const doc = `Authorization: Bearer ${SYNTHETIC_JWT}\nMARKER_JWT_T1_4`;

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await rtInput.fill(doc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('MARKER_JWT_T1_4') &&
          !text.includes(jwtSig) &&
          !text.includes(SYNTHETIC_JWT)
        );
      })
      .toBe(true);

    const webOut = await readFieldText(rtOutput);
    for (const secret of forbiddenJwtMaterial) {
      expect(webOut).not.toContain(secret);
    }

    await expect
      .poll(async () => await findingsList.innerText())
      .toMatch(decodedMetaRegex);
    const findingsText = await findingsList.innerText();
    for (const secret of forbiddenJwtMaterial) {
      expect(findingsText).not.toContain(secret);
    }

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('jwt-header.txt', doc);
      const outPath = ws.resolve('clean.txt');
      const res = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--out',
        outPath,
        '--fail-on',
        'none',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const jwtFinding = findings.find((f) =>
        decodedMetaRegex.test(
          `${f.title} ${f.message} ${f.maskedExcerpt ?? ''}`,
        ),
      );
      expect(jwtFinding).toBeDefined();

      const cleanText = await ws.readFile('clean.txt');
      for (const secret of forbiddenJwtMaterial) {
        expect(res.stdout).not.toContain(secret);
        expect(cleanText).not.toContain(secret);
      }
    }, 'rt04-t1-4-');
  });

  test('[RT-04] T1-5 Broad 25+ provider sweep via CLI yields distinct rule IDs and ZERO raw secrets in maskedExcerpt', async () => {
    const lines: string[] = [];
    const singleLineValues: string[] = [];

    for (const [key, value] of Object.entries(SYNTHETIC_SECRETS)) {
      if (value.includes('\n')) {
        lines.push('', value, '');
      } else {
        lines.push(`SECRET_${key}=${value}`);
        singleLineValues.push(value);
      }
    }
    lines.push(`JWT_TOKEN=${SYNTHETIC_JWT}`);

    const jwtSig = SYNTHETIC_JWT.split('.')[2] ?? '';
    expect(jwtSig.length).toBeGreaterThan(10);

    const pemBody =
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC9kM4vQ7wR2nX8';
    const opensshBody =
      'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz';

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('all-61-providers.env', lines.join('\n'));
      const outPath = ws.resolve('all-61-clean.env');

      const res = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--out',
        outPath,
        '--fail-on',
        'high',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(1);

      const findings = parseCliFindingsJson(res.stdout);
      const distinctRuleIds = new Set(findings.map((f) => f.id));
      expect(distinctRuleIds.size).toBeGreaterThanOrEqual(25);

      const forbiddenInStdout = [
        ...singleLineValues,
        pemBody,
        opensshBody,
        jwtSig,
      ];
      for (const secret of forbiddenInStdout) {
        expect(res.stdout).not.toContain(secret);
      }

      const cleanOut = await ws.readFile('all-61-clean.env');
      for (const value of Object.values(SYNTHETIC_SECRET_TIER_A)) {
        if (!value.includes('\n')) {
          expect(cleanOut).not.toContain(value);
        }
      }
      expect(cleanOut).not.toContain(pemBody);
      expect(cleanOut).not.toContain(opensshBody);
      expect(cleanOut).not.toContain(jwtSig);
    }, 'rt04-t1-5-');
  });
});
