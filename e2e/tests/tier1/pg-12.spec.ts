import { spawnSync } from 'node:child_process';
import path from 'node:path';
import {
  TEST_IDS,
  activateDemoLicense,
  expect,
  gotoRoute,
  readFieldText,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import {
  PG_COMPOSE_VULNERABLE,
  PG_DOCKERFILE_VULNERABLE,
  PG_GHA_VULNERABLE_RCE_COST,
  PG_K8S_VULNERABLE_MULTIDOC,
} from '../../helpers/data-fixtures';
import { buildZip, parseZip } from '../../helpers/zip-fixtures';

interface ParsedPatchInfo {
  hasABPrefix: boolean;
  targetRelPath: string;
}

function inspectUnifiedPatch(patchText: string): ParsedPatchInfo {
  const oldMatch = /^---\s+([^\t\r\n]+)/m.exec(patchText);
  const newMatch = /^\+\+\+\s+([^\t\r\n]+)/m.exec(patchText);
  const hunkMatch = /^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/m.exec(patchText);
  expect(oldMatch, 'Patch must contain a --- header line').not.toBeNull();
  expect(newMatch, 'Patch must contain a +++ header line').not.toBeNull();
  expect(hunkMatch, 'Patch must contain a valid @@ hunk header').not.toBeNull();

  const rawOld = (oldMatch?.[1] ?? '').trim();
  const rawNew = (newMatch?.[1] ?? '').trim();
  expect(rawOld).not.toBe('/dev/null');
  expect(rawNew).not.toBe('/dev/null');

  const hasABPrefix = rawOld.startsWith('a/') && rawNew.startsWith('b/');
  const targetRelPath = hasABPrefix ? rawOld.slice(2) : rawOld;

  expect(targetRelPath.length).toBeGreaterThan(0);
  expect(targetRelPath.startsWith('/')).toBe(false);
  expect(targetRelPath.includes('..')).toBe(false);
  expect(targetRelPath.includes('\\')).toBe(false);

  return { hasABPrefix, targetRelPath };
}

function runGit(
  args: readonly string[],
  cwd: string,
): { status: number | null; stdout: string; stderr: string } {
  const res = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
  return { status: res.status, stdout: res.stdout ?? '', stderr: res.stderr ?? '' };
}

function applyPatchWithGit(
  cwd: string,
  patchFilename: string,
  hasABPrefix: boolean,
): void {
  const baseArgs = hasABPrefix ? ['apply'] : ['apply', '-p0'];
  const check = runGit([...baseArgs, '--check', patchFilename], cwd);
  expect(
    check.status,
    `git apply --check failed (status=${String(check.status)}): ${check.stderr}`,
  ).toBe(0);

  const apply = runGit([...baseArgs, patchFilename], cwd);
  expect(
    apply.status,
    `git apply failed (status=${String(apply.status)}): ${apply.stderr}`,
  ).toBe(0);
}

test.describe('PG-12 Tier 1 — Downloadable Auto-Fix .patch & Fixed Artifact ZIP Bundle (Pro)', () => {
  test('[PG-12] T1-1 pg-export-patch-btn downloads valid unified .patch file with ---/+++/@@ hunks', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.pgInput).fill(`${PG_GHA_VULNERABLE_RCE_COST}\n`);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/permissions|write-all/i);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    await expect
      .poll(async () => await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff)), {
        timeout: 10_000,
      })
      .toMatch(/^@@\s+-\d+|^(?:---|\+\+\+)\s+/m);

    const downloaded = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportPatchBtn).click(),
    );
    expect(downloaded.filename).toMatch(/\.(patch|diff)$/i);
    expect(downloaded.sizeBytes).toBeGreaterThan(0);
    inspectUnifiedPatch(downloaded.text);
    expect(downloaded.text).toMatch(/^\+[^+]/m);
  });

  test('[PG-12] T1-2 Exported .patch applies cleanly via real git apply --check on original file copy', async ({
    page,
  }) => {
    const original = `${PG_GHA_VULNERABLE_RCE_COST}\n`;

    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.pgInput).fill(original);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/permissions|write-all/i);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    await expect
      .poll(async () => await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff)), {
        timeout: 10_000,
      })
      .toMatch(/^@@\s+-\d+/m);

    const downloaded = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportPatchBtn).click(),
    );
    const { hasABPrefix, targetRelPath } = inspectUnifiedPatch(downloaded.text);

    await withTempDir(async (ws) => {
      const init = runGit(['init', '-q'], ws.dir);
      expect(init.status, `git init failed: ${init.stderr}`).toBe(0);

      const targetAbs = await ws.writeFile(targetRelPath, original);
      await ws.writeFile('web-fix.patch', downloaded.text);

      const beforeRes = await runPipeguard([
        'audit',
        targetAbs,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(beforeRes.exitCode, `Baseline stderr: ${beforeRes.stderr}`).toBe(0);
      const beforeCount = parseCliFindingsJson(beforeRes.stdout).length;
      expect(beforeCount).toBeGreaterThan(0);

      applyPatchWithGit(ws.dir, 'web-fix.patch', hasABPrefix);

      const afterRes = await runPipeguard([
        'audit',
        targetAbs,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(afterRes.exitCode, `Post-git-apply audit stderr: ${afterRes.stderr}`).toBe(0);
      const afterCount = parseCliFindingsJson(afterRes.stdout).length;
      expect(afterCount).toBeLessThan(beforeCount);
    });
  });

  test('[PG-12] T1-3 pg-export-zip-btn downloads valid ZIP of patched manifests whose re-audit reduces findings', async ({
    page,
  }) => {
    const origFiles = {
      '.github/workflows/ci.yml': `${PG_GHA_VULNERABLE_RCE_COST}\n`,
      Dockerfile: `${PG_DOCKERFILE_VULNERABLE}\n`,
      'docker-compose.yml': `${PG_COMPOSE_VULNERABLE}\n`,
    };
    const inputZip = buildZip(origFiles, { compress: true });

    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles({
      name: 'vuln-bundle.zip',
      mimeType: 'application/zip',
      buffer: inputZip,
    });

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          return (
            text.includes('ci.yml') &&
            text.includes('Dockerfile') &&
            text.includes('docker-compose.yml')
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const autofixBtn = page.getByTestId(TEST_IDS.pgAutofixBtn);
    if (
      (await autofixBtn.isVisible().catch(() => false)) &&
      (await autofixBtn.isEnabled().catch(() => false))
    ) {
      await autofixBtn.click();
    }

    const downloaded = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportZipBtn).click(),
    );
    expect(downloaded.filename).toMatch(/\.zip$/i);
    const entries = parseZip(downloaded.buffer);
    expect(entries.size).toBeGreaterThanOrEqual(3);

    await withTempDir(async (ws) => {
      for (const [rel, content] of Object.entries(origFiles)) {
        await ws.writeFile(`orig/${rel}`, content);
      }
      let fixedGha = '';
      let fixedDf = '';
      let fixedCompose = '';
      for (const [entryName, entryBuffer] of entries.entries()) {
        expect(entryName.startsWith('/')).toBe(false);
        expect(entryName.includes('..')).toBe(false);
        expect(entryName.includes('\\')).toBe(false);
        await ws.writeFile(`fixed/${entryName}`, entryBuffer);
        const base = path.posix.basename(entryName);
        if (base === 'ci.yml') fixedGha = entryBuffer.toString('utf8');
        if (base === 'Dockerfile') fixedDf = entryBuffer.toString('utf8');
        if (base === 'docker-compose.yml') fixedCompose = entryBuffer.toString('utf8');
      }

      // Anti-bypass: verify extracted fixed manifests preserve original workload structure (not empty/stub files)
      expect(fixedGha, 'Fixed ZIP missing preserved GHA jobs:').toContain('jobs:');
      expect(fixedGha, 'Fixed ZIP missing preserved matrix-build job').toContain('matrix-build:');
      expect(fixedDf, 'Fixed ZIP missing Dockerfile builder stage').toMatch(/AS\s+builder/i);
      expect(fixedDf, 'Fixed ZIP missing Dockerfile runtime stage').toMatch(/AS\s+runtime/i);
      expect(fixedDf, 'Fixed ZIP missing Dockerfile CMD').toMatch(/^\s*CMD\b/im);
      expect(fixedCompose, 'Fixed ZIP missing Compose api service').toMatch(/^\s*api:/m);
      expect(fixedCompose, 'Fixed ZIP missing Compose postgres service').toMatch(/^\s*postgres:/m);
      expect(fixedCompose, 'Fixed ZIP missing Compose redis service').toMatch(/^\s*redis:/m);

      const origRes = await runPipeguard([
        'audit',
        ws.resolve('orig'),
        '--format',
        'json',
        '--fail-on',
        'none',
        '--license-key',
        licenseKey,
      ]);
      expect(origRes.exitCode, `orig dir audit stderr: ${origRes.stderr}`).toBe(0);
      const beforeFindings = parseCliFindingsJson(origRes.stdout);
      expect(beforeFindings.length).toBeGreaterThan(0);

      const fixedRes = await runPipeguard([
        'audit',
        ws.resolve('fixed'),
        '--format',
        'json',
        '--fail-on',
        'none',
        '--license-key',
        licenseKey,
      ]);
      expect(fixedRes.exitCode, `fixed dir audit stderr: ${fixedRes.stderr}`).toBe(0);
      const afterFindings = parseCliFindingsJson(fixedRes.stdout);
      expect(afterFindings.length).toBeLessThan(beforeFindings.length);
      expect(
        afterFindings.length,
        'Non-fixable findings (e.g., curl | bash, sudo chmod 777) must remain after mechanical autofix',
      ).toBeGreaterThan(0);
    });
  });

  test('[PG-12] T1-4 CLI --autofix --patch-out writes git-apply-compatible patch reducing findings after apply', async ({
    page,
  }) => {
    const licenseKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      const init = runGit(['init', '-q'], ws.dir);
      expect(init.status, `git init failed: ${init.stderr}`).toBe(0);

      await ws.writeFile('ci.yml', `${PG_GHA_VULNERABLE_RCE_COST}\n`);

      const beforeRes = await runPipeguard(
        ['audit', 'ci.yml', '--type', 'github-actions', '--format', 'json', '--fail-on', 'none'],
        { cwd: ws.dir },
      );
      expect(beforeRes.exitCode, `Baseline stderr: ${beforeRes.stderr}`).toBe(0);
      const beforeFindings = parseCliFindingsJson(beforeRes.stdout);
      expect(beforeFindings.length).toBeGreaterThanOrEqual(5);

      const patchRes = await runPipeguard(
        [
          'audit',
          'ci.yml',
          '--type',
          'github-actions',
          '--autofix',
          '--patch-out',
          'fix.patch',
          '--fail-on',
          'none',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(patchRes.exitCode, `--patch-out stderr: ${patchRes.stderr}`).toBe(0);

      const patchText = await ws.readFile('fix.patch');
      const { hasABPrefix, targetRelPath } = inspectUnifiedPatch(patchText);
      expect(path.posix.basename(targetRelPath)).toBe('ci.yml');

      applyPatchWithGit(ws.dir, 'fix.patch', hasABPrefix);

      const afterRes = await runPipeguard(
        ['audit', 'ci.yml', '--type', 'github-actions', '--format', 'json', '--fail-on', 'none'],
        { cwd: ws.dir },
      );
      expect(afterRes.exitCode, `Re-audit stderr: ${afterRes.stderr}`).toBe(0);
      const afterFindings = parseCliFindingsJson(afterRes.stdout);
      expect(afterFindings.length).toBeLessThan(beforeFindings.length);
    });
  });

  test('[PG-12] T1-5 Patch export works across all 4 artifact types (GHA, Dockerfile, K8s, Compose)', async ({
    page,
  }) => {
    const licenseKey = await resolveDemoLicenseKey({ page });
    const artifacts = [
      {
        subdir: 'gha',
        file: 'ci.yml',
        type: 'github-actions',
        content: `${PG_GHA_VULNERABLE_RCE_COST}\n`,
      },
      {
        subdir: 'docker',
        file: 'Dockerfile',
        type: 'dockerfile',
        content: `${PG_DOCKERFILE_VULNERABLE}\n`,
      },
      {
        subdir: 'k8s',
        file: 'manifest.yaml',
        type: 'kubernetes',
        content: `${PG_K8S_VULNERABLE_MULTIDOC}\n`,
      },
      {
        subdir: 'compose',
        file: 'docker-compose.yml',
        type: 'compose',
        content: `${PG_COMPOSE_VULNERABLE}\n`,
      },
    ] as const;

    await withTempDir(async (ws) => {
      for (const item of artifacts) {
        await ws.writeFile(`${item.subdir}/${item.file}`, item.content);
        const subDir = ws.resolve(item.subdir);
        const init = runGit(['init', '-q'], subDir);
        expect(init.status, `[${item.type}] git init failed: ${init.stderr}`).toBe(0);

        const beforeRes = await runPipeguard(
          ['audit', item.file, '--type', item.type, '--format', 'json', '--fail-on', 'none'],
          { cwd: subDir },
        );
        expect(beforeRes.exitCode, `[${item.type}] baseline stderr: ${beforeRes.stderr}`).toBe(0);
        const beforeCount = parseCliFindingsJson(beforeRes.stdout).length;
        expect(beforeCount, `[${item.type}] expected baseline findings > 0`).toBeGreaterThan(0);

        const patchRes = await runPipeguard(
          [
            'audit',
            item.file,
            '--type',
            item.type,
            '--autofix',
            '--patch-out',
            'fix.patch',
            '--fail-on',
            'none',
            '--license-key',
            licenseKey,
          ],
          { cwd: subDir },
        );
        expect(patchRes.exitCode, `[${item.type}] --patch-out stderr: ${patchRes.stderr}`).toBe(0);

        const patchText = await ws.readFile(`${item.subdir}/fix.patch`);
        const { hasABPrefix } = inspectUnifiedPatch(patchText);
        applyPatchWithGit(subDir, 'fix.patch', hasABPrefix);

        const afterRes = await runPipeguard(
          ['audit', item.file, '--type', item.type, '--format', 'json', '--fail-on', 'none'],
          { cwd: subDir },
        );
        expect(afterRes.exitCode, `[${item.type}] re-audit stderr: ${afterRes.stderr}`).toBe(0);
        const afterCount = parseCliFindingsJson(afterRes.stdout).length;
        expect(
          afterCount,
          `[${item.type}] expected post-patch findings (${afterCount}) < baseline (${beforeCount})`,
        ).toBeLessThan(beforeCount);
      }
    });
  });
});
