import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  assertProActionGated,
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
  PG_GHA_HARDENED,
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

async function dismissLicenseModalIfVisible(page: Page): Promise<void> {
  const modal = page.getByTestId(TEST_IDS.licenseModal);
  if (!(await modal.isVisible().catch(() => false))) {
    return;
  }
  await page.keyboard.press('Escape');
  if (!(await modal.isVisible().catch(() => false))) {
    return;
  }
  const closeBtn = modal
    .locator(
      'button[aria-label*="close" i], button:has-text("Close"), button:has-text("×"), button:has-text("Done")',
    )
    .first();
  if (await closeBtn.isVisible().catch(() => false)) {
    await closeBtn.click();
  } else {
    await page.getByTestId(TEST_IDS.licenseStatusBtn).click();
  }
  await expect(modal).toBeHidden({ timeout: 5_000 });
}

test.describe('PG-12 Tier 2 — Patch Pro Gate, Clean No-Op, No-EOF-Newline, Unwritable Dir & Safe ZIP Paths', () => {
  test('[PG-12] T2-1 Pro Gate (Web & CLI): .patch & fixed ZIP export blocked without Pro license (CLI --patch-out exits code 2)', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();

    await page.getByTestId(TEST_IDS.pgInput).fill(`${PG_GHA_VULNERABLE_RCE_COST}\n`);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/permissions|write-all/i);
    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    await expect
      .poll(async () => await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff)), {
        timeout: 10_000,
      })
      .toMatch(/^@@\s+-\d+|^(?:---|\+\+\+)\s+/m);

    await assertProActionGated(page, page.getByTestId(TEST_IDS.pgExportPatchBtn));
    await dismissLicenseModalIfVisible(page);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.pgExportZipBtn));

    // CLI without license (stripLicenseEnv: true by default) => MUST exit 2 & NOT create file
    await withTempDir(async (ws) => {
      await ws.writeFile('ci.yml', `${PG_GHA_VULNERABLE_RCE_COST}\n`);
      const res = await runPipeguard(
        ['audit', 'ci.yml', '--autofix', '--patch-out', 'out.patch', '--fail-on', 'none'],
        { cwd: ws.dir },
      );
      expect(res.exitCode).toBe(2);
      expect(res.stderr).toMatch(/license|pro/i);
      expect(existsSync(ws.resolve('out.patch'))).toBe(false);
    });
  });

  test('[PG-12] T2-2 Clean config with 0 fixable findings handles .patch export gracefully (empty/no-op or disabled, never corrupt hunk)', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    await withTempDir(async (ws) => {
      await ws.writeFile('hardened.yml', `${PG_GHA_HARDENED}\n`);
      const res = await runPipeguard(
        [
          'audit',
          'hardened.yml',
          '--type',
          'github-actions',
          '--autofix',
          '--patch-out',
          'noop.patch',
          '--fail-on',
          'none',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(res.exitCode, `Clean --patch-out stderr: ${res.stderr}`).toBe(0);
      if (existsSync(ws.resolve('noop.patch'))) {
        const patchText = await ws.readFile('noop.patch');
        expect(patchText.trim() === '' || !/^@@\s+-\d+/m.test(patchText)).toBe(true);
      }
    });

    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const gradeEl = page.getByTestId(TEST_IDS.pgPostureGrade);

    // Seed vulnerable workflow first so transition to Grade A proves genuine worker evaluation
    await pgInput.fill(`${PG_GHA_VULNERABLE_RCE_COST}\n`);
    await expect(list).toContainText(/write-all|permissions/i);
    await expect(gradeEl).toHaveText(/\b[DEF]\b/);

    await pgInput.fill(`${PG_GHA_HARDENED}\n`);
    await expect(gradeEl).toHaveText(/\bA\b/);
    await expect(list).not.toContainText(/write-all|permissions/i);

    const autofixBtn = page.getByTestId(TEST_IDS.pgAutofixBtn);
    if (
      (await autofixBtn.isVisible().catch(() => false)) &&
      (await autofixBtn.isEnabled().catch(() => false))
    ) {
      await autofixBtn.click();
    }

    const patchBtn = page.getByTestId(TEST_IDS.pgExportPatchBtn);
    if (await patchBtn.isDisabled()) {
      await expect(patchBtn).toBeDisabled();
    } else {
      const downloadPromise = page.waitForEvent('download', { timeout: 1_000 }).catch(() => null);
      await patchBtn.click();
      const dl = await downloadPromise;
      if (dl !== null) {
        const dlPath = await dl.path();
        expect(dlPath, 'Expected downloaded patch temp file path').not.toBeNull();
        if (!dlPath) {
          throw new Error('Expected downloaded patch temp file path');
        }
        const text = await readFile(dlPath, 'utf8');
        expect(text.trim() === '' || !/^@@\s+-\d+/m.test(text)).toBe(true);
      }
    }
    expect(await readFieldText(pgInput)).toBe(`${PG_GHA_HARDENED}\n`);
    expect(pageErrors).toEqual([]);
  });

  test('[PG-12] T2-3 Input file lacking trailing newline still produces valid git-apply-compatible patch', async ({
    page,
  }) => {
    const licenseKey = await resolveDemoLicenseKey({ page });
    const ghaNoEof = PG_GHA_VULNERABLE_RCE_COST.replace(/\r?\n+$/, '');
    const dfNoEof = PG_DOCKERFILE_VULNERABLE.replace(/\r?\n+$/, '');
    expect(ghaNoEof.endsWith('\n')).toBe(false);
    expect(dfNoEof.endsWith('\n')).toBe(false);

    const cases = [
      { subdir: 'gha', file: 'no-eof-nl.yml', type: 'github-actions', content: ghaNoEof },
      { subdir: 'docker', file: 'Dockerfile', type: 'dockerfile', content: dfNoEof },
    ] as const;

    await withTempDir(async (ws) => {
      for (const item of cases) {
        await ws.writeFile(`${item.subdir}/${item.file}`, item.content);
        const subDir = ws.resolve(item.subdir);
        const init = runGit(['init', '-q'], subDir);
        expect(init.status, `[${item.type}] git init failed: ${init.stderr}`).toBe(0);

        const beforeRes = await runPipeguard(
          ['audit', item.file, '--type', item.type, '--format', 'json', '--fail-on', 'none'],
          { cwd: subDir },
        );
        expect(beforeRes.exitCode).toBe(0);
        const beforeCount = parseCliFindingsJson(beforeRes.stdout).length;
        expect(beforeCount).toBeGreaterThan(0);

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
        expect(patchRes.exitCode, `[${item.type}] no-EOF --patch-out stderr: ${patchRes.stderr}`).toBe(
          0,
        );

        const patchText = await ws.readFile(`${item.subdir}/fix.patch`);
        const { hasABPrefix } = inspectUnifiedPatch(patchText);
        applyPatchWithGit(subDir, 'fix.patch', hasABPrefix);

        const afterRes = await runPipeguard(
          ['audit', item.file, '--type', item.type, '--format', 'json', '--fail-on', 'none'],
          { cwd: subDir },
        );
        expect(afterRes.exitCode).toBe(0);
        expect(parseCliFindingsJson(afterRes.stdout).length).toBeLessThan(beforeCount);
      }
    });
  });

  test('[PG-12] T2-4 CLI --patch-out targeting non-existent/unwritable parent directory exits deterministically with code 2', async ({
    page,
  }) => {
    const licenseKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      await ws.writeFile('ci.yml', `${PG_GHA_VULNERABLE_RCE_COST}\n`);
      // Creating a regular file as a parent component forces deterministic ENOTDIR even as root or with mkdir -p
      await ws.writeFile('not-a-dir', 'blocker');
      const badPatchOut = ws.resolve('not-a-dir/missing-parent/fix.patch');

      const res = await runPipeguard(
        [
          'audit',
          'ci.yml',
          '--type',
          'github-actions',
          '--autofix',
          '--patch-out',
          badPatchOut,
          '--fail-on',
          'none',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(2);
      expect(res.stderr.trim().length).toBeGreaterThan(0);
    });
  });

  test('[PG-12] T2-5 Batch fixed ZIP preserves clean relative paths with zero path-traversal segments', async ({
    page,
  }) => {
    const nestedZip = buildZip(
      {
        '.github/workflows/ci.yml': `${PG_GHA_VULNERABLE_RCE_COST}\n`,
        'services/billing/Dockerfile': `${PG_DOCKERFILE_VULNERABLE}\n`,
        'deploy/k8s/payments.yaml': `${PG_K8S_VULNERABLE_MULTIDOC}\n`,
        'infra/docker-compose.yml': `${PG_COMPOSE_VULNERABLE}\n`,
      },
      { compress: true },
    );

    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles({
      name: 'nested-repo.zip',
      mimeType: 'application/zip',
      buffer: nestedZip,
    });

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          return (
            text.includes('ci.yml') &&
            text.includes('Dockerfile') &&
            text.includes('payments.yaml') &&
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
    const entries = parseZip(downloaded.buffer);
    expect(entries.size).toBeGreaterThanOrEqual(4);

    const names = Array.from(entries.keys());
    for (const entryName of names) {
      expect(entryName.startsWith('/'), `Absolute ZIP path: "${entryName}"`).toBe(false);
      expect(entryName.includes('\\'), `Backslash in ZIP path: "${entryName}"`).toBe(false);
      expect(entryName.split('/').includes('..'), `Parent traversal in ZIP path: "${entryName}"`).toBe(
        false,
      );
      expect(entryName.split('/').includes('.'), `Dot segment in ZIP path: "${entryName}"`).toBe(
        false,
      );
      expect(/^[A-Za-z]:/.test(entryName), `Drive letter in ZIP path: "${entryName}"`).toBe(false);
    }

    const basenames = new Set(names.map((n) => path.posix.basename(n)));
    expect(basenames.has('ci.yml')).toBe(true);
    expect(basenames.has('Dockerfile')).toBe(true);
    expect(basenames.has('payments.yaml')).toBe(true);
    expect(basenames.has('docker-compose.yml')).toBe(true);
  });
});
