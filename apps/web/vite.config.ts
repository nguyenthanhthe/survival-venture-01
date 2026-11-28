import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { DEFAULT_BASE_PATH, normalizeBasePath } from '@suite/config';

const basePath = normalizeBasePath(process.env.VITE_BASE_PATH ?? DEFAULT_BASE_PATH);

export default defineConfig({
  base: basePath,
  plugins: [react(), tailwindcss()],
  resolve: {
    conditions: ['@suite/source', 'browser', 'module', 'import', 'default'],
  },
  worker: {
    format: 'es',
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    target: 'es2022',
  },
});
