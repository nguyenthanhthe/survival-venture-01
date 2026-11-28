import { chmodSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, '..');
const distDir = path.join(pkgRoot, 'dist');

mkdirSync(distDir, { recursive: true });

const targets = [
  { entry: 'src/bin-cli.ts', out: 'cli.mjs' },
  { entry: 'src/bin-redactrail.ts', out: 'redactrail.mjs' },
  { entry: 'src/bin-pipeguard.ts', out: 'pipeguard.mjs' },
];

for (const target of targets) {
  const outfile = path.join(distDir, target.out);
  await esbuild.build({
    entryPoints: [path.join(pkgRoot, target.entry)],
    outfile,
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node22',
    minify: false,
    sourcemap: false,
    mainFields: ['module', 'main'],
    banner: {
      js: "#!/usr/bin/env node\nimport { createRequire as __createRequire } from 'node:module';\nconst require = __createRequire(import.meta.url);\n",
    },
    conditions: ['@suite/source', 'import', 'module', 'node', 'default'],
  });
  chmodSync(outfile, 0o755);
}

console.log(`Built standalone CLI bundles in ${distDir}: ${targets.map((t) => t.out).join(', ')}`);
