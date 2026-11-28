import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const E2E_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TSCONFIG_PATH = path.join(E2E_ROOT, 'tsconfig.json');

function walkTsFiles(dir) {
  if (!fs.existsSync(dir)) return [];
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'test-results' || entry.name === 'playwright-report') {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkTsFiles(full));
    } else if (entry.isFile() && full.endsWith('.ts')) {
      results.push(full);
    }
  }
  return results;
}

function globToRegExp(globPattern) {
  const normalized = globPattern.replace(/\\/g, '/').replace(/^\.\//, '');
  let regexStr = '^';
  let i = 0;
  while (i < normalized.length) {
    const ch = normalized[i];
    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        if (normalized[i + 2] === '/') {
          regexStr += '(?:.*/)?';
          i += 3;
        } else {
          regexStr += '.*';
          i += 2;
        }
      } else {
        regexStr += '[^/]*';
        i += 1;
      }
    } else if (ch === '?') {
      regexStr += '[^/]';
      i += 1;
    } else if ('.+^${}()|[]\\'.includes(ch)) {
      regexStr += `\\${ch}`;
      i += 1;
    } else {
      regexStr += ch;
      i += 1;
    }
  }
  regexStr += '$';
  return new RegExp(regexStr);
}

function resolveTargetArg(rawArg, allE2eTsFiles) {
  const hasGlob = /[*?]/.test(rawArg);
  if (hasGlob) {
    // Strip leading e2e/ if caller invoked from repo root with e2e/tests/...
    const stripped = rawArg.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^e2e\//, '');
    const rx = globToRegExp(stripped);
    return allE2eTsFiles.filter((absFile) => {
      const rel = path.relative(E2E_ROOT, absFile).replace(/\\/g, '/');
      return rx.test(rel);
    });
  }

  const candidates = [
    path.resolve(E2E_ROOT, rawArg),
    path.resolve(process.cwd(), rawArg),
  ];
  for (const cand of candidates) {
    if (!fs.existsSync(cand)) continue;
    const stat = fs.statSync(cand);
    if (stat.isFile()) {
      return cand.endsWith('.ts') ? [cand] : [];
    }
    if (stat.isDirectory()) {
      return walkTsFiles(cand);
    }
  }
  return [];
}

function formatDiagnostics(diagnostics) {
  const host = {
    getCanonicalFileName: (f) => f,
    getCurrentDirectory: () => E2E_ROOT,
    getNewLine: () => '\n',
  };
  return ts.formatDiagnosticsWithColorAndContext(diagnostics, host);
}

/**
 * Runs a strict scoped TypeScript typecheck using e2e/tsconfig.json compiler options.
 * Supports:
 * - `--infra`: checks playwright.config.ts + helpers/**\/*.ts only
 * - positional files/dirs/globs: checks infra + matched files (fail-closed if any target matches 0 files)
 * - no args: checks all files matched by e2e/tsconfig.json
 */
export function runScopedTypecheck(rawArgs = [], options = {}) {
  const silent = options.silent === true;
  const args = rawArgs.filter((a) => a !== '--');

  let infraOnly = false;
  const targetArgs = [];

  for (const arg of args) {
    if (arg === '--infra') {
      infraOnly = true;
    } else if (arg.startsWith('-')) {
      const msg = `[typecheck-scoped] Unknown flag: ${arg}`;
      if (!silent) console.error(msg);
      return { ok: false, exitCode: 2, fileCount: 0, message: msg };
    } else {
      targetArgs.push(arg);
    }
  }

  if (infraOnly && targetArgs.length > 0) {
    const msg = '[typecheck-scoped] Cannot combine --infra with positional file targets.';
    if (!silent) console.error(msg);
    return { ok: false, exitCode: 2, fileCount: 0, message: msg };
  }

  const configFile = ts.readConfigFile(TSCONFIG_PATH, ts.sys.readFile);
  if (configFile.error) {
    const formatted = formatDiagnostics([configFile.error]);
    if (!silent) console.error(formatted);
    return { ok: false, exitCode: 1, fileCount: 0, message: formatted };
  }

  const parsed = ts.parseJsonConfigFileContent(
    configFile.config,
    ts.sys,
    E2E_ROOT,
    undefined,
    TSCONFIG_PATH,
  );
  if (parsed.errors.length > 0) {
    const formatted = formatDiagnostics(parsed.errors);
    if (!silent) console.error(formatted);
    return { ok: false, exitCode: 1, fileCount: 0, message: formatted };
  }

  const infraFiles = [];
  const configTs = path.join(E2E_ROOT, 'playwright.config.ts');
  if (fs.existsSync(configTs)) {
    infraFiles.push(configTs);
  }
  infraFiles.push(...walkTsFiles(path.join(E2E_ROOT, 'helpers')));

  let rootNames;
  if (infraOnly) {
    rootNames = [...new Set(infraFiles)].sort();
  } else if (targetArgs.length > 0) {
    const allE2eTsFiles = walkTsFiles(E2E_ROOT);
    const matched = [];
    for (const target of targetArgs) {
      const hits = resolveTargetArg(target, allE2eTsFiles);
      if (hits.length === 0) {
        const msg = `[typecheck-scoped] Fail-closed: target "${target}" matched 0 TypeScript files.`;
        if (!silent) console.error(msg);
        return { ok: false, exitCode: 1, fileCount: 0, message: msg };
      }
      matched.push(...hits);
    }
    rootNames = [...new Set([...infraFiles, ...matched])].sort();
  } else {
    rootNames = [...new Set(parsed.fileNames)].sort();
  }

  if (rootNames.length === 0) {
    const msg = '[typecheck-scoped] Fail-closed: 0 TypeScript files resolved to typecheck.';
    if (!silent) console.error(msg);
    return { ok: false, exitCode: 1, fileCount: 0, message: msg };
  }

  const program = ts.createProgram({
    rootNames,
    options: {
      ...parsed.options,
      noEmit: true,
    },
  });

  const diagnostics = ts.getPreEmitDiagnostics(program);
  if (diagnostics.length > 0) {
    const formatted = formatDiagnostics(diagnostics);
    if (!silent) console.error(formatted);
    return {
      ok: false,
      exitCode: 1,
      fileCount: rootNames.length,
      diagnosticsCount: diagnostics.length,
      message: formatted,
    };
  }

  const summary = `[typecheck-scoped] OK — ${rootNames.length} file(s) passed strict typecheck with 0 errors.`;
  if (!silent) console.log(summary);
  return { ok: true, exitCode: 0, fileCount: rootNames.length, diagnosticsCount: 0, message: summary };
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const result = runScopedTypecheck(process.argv.slice(2));
  process.exit(result.exitCode);
}
