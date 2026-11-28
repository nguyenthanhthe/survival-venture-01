import { SUITE_NAME, SUITE_VERSION } from '@suite/config';
import { CliUsageError } from './args.js';
import { runPipeguardCli } from './pipeguard.js';
import { runRedactrailCli } from './redactrail.js';

export function printRootHelp(): void {
  process.stdout.write(
    [
      `${SUITE_NAME} CLI v${SUITE_VERSION}`,
      '',
      'Usage:',
      '  devsec-kit <tool> <subcommand> [options]',
      '',
      'Tools:',
      '  redactrail   Zero-egress PII, secret, HAR & AI-prompt sanitizer (scan, rehydrate)',
      '  pipeguard    CI/CD, Dockerfile, Kubernetes & Compose security + 2026 cost auditor (audit)',
      '',
      'Examples:',
      '  node cli.mjs redactrail scan .env --mode mask --format sarif --out .env.clean',
      '  node cli.mjs pipeguard audit .github/workflows/ci.yml --autofix --format json',
      '',
      'Run "<tool> --help" for tool-specific flags and exit codes.',
      '',
    ].join('\n'),
  );
}

export async function runUnifiedCli(argv: readonly string[]): Promise<number> {
  const tool = argv[0];
  if (!tool || tool === '--help' || tool === '-h') {
    printRootHelp();
    return 0;
  }
  if (tool === '--version' || tool === '-v') {
    process.stdout.write(`${SUITE_VERSION}\n`);
    return 0;
  }

  if (tool === 'redactrail') {
    return runRedactrailCli(argv.slice(1));
  }
  if (tool === 'pipeguard') {
    return runPipeguardCli(argv.slice(1));
  }

  throw new CliUsageError(`Unknown tool: "${tool}". Expected "redactrail" or "pipeguard".`);
}

export async function executeAndExit(runner: (argv: readonly string[]) => Promise<number>): Promise<void> {
  try {
    const code = await runner(process.argv.slice(2));
    process.exitCode = code;
  } catch (err) {
    if (err instanceof CliUsageError) {
      process.stderr.write(`Error: ${err.message}\n`);
      process.exitCode = err.exitCode;
      return;
    }
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Error: ${msg}\n`);
    process.exitCode = 2;
  }
}

export { CliUsageError, runPipeguardCli, runRedactrailCli };
