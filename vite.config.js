import { defineConfig, loadEnv } from 'vite';

const DEV_BACKEND = 'http://localhost:5000';

function readBackendUrl(value) {
  if (!value) return '';
  try {
    return new URL(value).origin;
  } catch {
    throw new Error(`VITE_BACKEND_URL must be a full address like https://api.example.com, got: ${value}`);
  }
}

/** Adds the Content-Security-Policy to the built page. The dev server needs inline code, so it has none. */
function contentSecurityPolicy(backendUrl) {
  const policy = [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self'",
    "font-src 'self'",
    `connect-src 'self' ${backendUrl}`.trim(),
    "base-uri 'none'",
    "form-action 'none'",
    "require-trusted-types-for 'script'",
    'trusted-types client-trace-demo',
  ].join('; ');
  return {
    name: 'content-security-policy',
    apply: 'build',
    transformIndexHtml: () => [
      {
        tag: 'meta',
        attrs: { 'http-equiv': 'Content-Security-Policy', content: policy },
        injectTo: 'head-prepend',
      },
    ],
  };
}

export default defineConfig(({ command, mode }) => {
  const isBuild = command === 'build';
  const setting = loadEnv(mode, import.meta.dirname, 'VITE_').VITE_BACKEND_URL;
  const backendUrl = readBackendUrl(setting || (isBuild ? '' : DEV_BACKEND));
  if (isBuild && !backendUrl) {
    console.warn('\nVITE_BACKEND_URL is not set. Demos that need the backend will not work in this build.\n');
  }

  return {
    // Relative paths, so the build works on any static path
    base: './',
    define: { __BACKEND_URL__: JSON.stringify(backendUrl) },
    plugins: [contentSecurityPolicy(backendUrl)],
    build: { modulePreload: { polyfill: false }, assetsInlineLimit: 0 },
    server: { port: 3000, strictPort: true },
    preview: { port: 3000, strictPort: true },
  };
});
