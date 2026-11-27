import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const rootDir = fileURLToPath(new URL('.', import.meta.url));
const pkgSrc = (dir: string): string => resolve(rootDir, `packages/${dir}/src/index.ts`);

export default defineConfig({
  resolve: {
    conditions: ['@suite/source'],
    alias: [
      { find: /^@suite\/config$/, replacement: pkgSrc('shared-config') },
      {
        find: /^@suite\/license\/dev-keys$/,
        replacement: resolve(rootDir, 'packages/shared-license/src/devKeys.ts'),
      },
      { find: /^@suite\/license$/, replacement: pkgSrc('shared-license') },
      { find: /^@suite\/reporters$/, replacement: pkgSrc('shared-reporters') },
      { find: /^@suite\/redactrail-core$/, replacement: pkgSrc('redactrail-core') },
      { find: /^@suite\/pipeguard-core$/, replacement: pkgSrc('pipeguard-core') },
      { find: /^@suite\/cli$/, replacement: pkgSrc('cli') },
    ],
  },
  test: {
    environment: 'node',
    include: [
      'packages/*/src/**/*.test.ts',
      'packages/*/test/**/*.test.ts',
    ],
    exclude: [
      '**/node_modules/**',
      '**/dist/**',
      'e2e/**',
      'apps/**',
    ],
    passWithNoTests: false,
  },
});
