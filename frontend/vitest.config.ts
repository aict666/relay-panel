import { defineConfig, mergeConfig } from 'vitest/config';
import viteConfig from './vite.config';

// v0.4.10: separate vitest config. vite.config.ts stays a pure vite config
// (so `vite build` and tsc see no unknown `test` field); this file adds the
// test settings on top. mergeConfig keeps the two in sync automatically.
export default mergeConfig(
  viteConfig,
  defineConfig({
    test: {
      // Component tests need a DOM. Pure-logic tests (e.g. version.test) are
      // unaffected — jsdom provides a window they simply don't touch.
      environment: 'jsdom',
      setupFiles: ['./src/test/setup.ts'],
      exclude: ['node_modules', 'dist'],
      // React's scheduler can fire one last setImmediate tick after vitest has
      // torn down a file's jsdom environment; that tick throws
      // "window is not defined" from react-dom with no test left to affect.
      // Ignore exactly that teardown race; every other unhandled error still
      // fails the run.
      onUnhandledError(error) {
        const stack = String((error as { stack?: unknown }).stack ?? '');
        if (
          (error as { name?: unknown }).name === 'ReferenceError' &&
          (error as { message?: unknown }).message === 'window is not defined' &&
          stack.includes('react-dom') &&
          stack.includes('scheduler')
        ) {
          return false;
        }
      },
    },
  })
);
