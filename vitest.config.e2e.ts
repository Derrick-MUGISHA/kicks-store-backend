import { generateKeyPairSync } from 'node:crypto';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: { tsconfigPaths: true },
  test: {
    globals: true,
    env: {
      DATABASE_URL:
        process.env.AUTH_TEST_DATABASE_URL ??
        'postgresql://127.0.0.1/kicks_test',
      JWT_SIGNING_KEY: generateKeyPairSync('ec', { namedCurve: 'P-256' })
        .privateKey.export({ format: 'der', type: 'pkcs8' })
        .toString('base64'),
    },
    root: './',
    include: ['**/*.e2e-spec.ts'],
  },
});
