# AGENT.md — Client-Trace

This file is for AI assistants working on this codebase. Read it before making changes.

---

## What This Project Is

**client-trace** is a zero-dependency, browser-native security and telemetry library for web applications. It provides modular functions to detect tampering, identify devices, monitor behavior, and secure data transport — all using the Web Crypto API.

- **npm**: `client-trace`
- **Version**: 2.2.0
- **Type**: ES module (`"type": "module"`)
- **Entry**: `index.js` → `src/index.js`
- **License**: ISC

---

## Repository Layout

```
client-trace/
├── index.js                    # Root re-export of src/index.js
├── server.js, server.d.ts      # Server-side verification helpers, the only server code
├── index.d.ts                  # Hand-written TypeScript types; update when the public API changes
├── src/
│   ├── index.js                # Aggregates and re-exports everything; also exports collectSecurityReport()
│   ├── integrity/
│   │   ├── bundleCheck.js      # verifyBundleIntegrity()
│   │   └── sessionToken.js     # generateSessionToken()
│   ├── fingerprint/
│   │   ├── device.js           # getDeviceFingerprint()
│   │   ├── visitorDetect.js    # detectVisitor(), startVisitorMonitoring(), stopVisitorMonitoring()
│   │   └── botDetect.js        # startBehaviorMonitoring(), stopBehaviorMonitoring(), detectBot()
│   ├── network/
│   │   ├── proxyDetect.js      # detectProxy()
│   │   ├── tamperDetect.js     # detectNetworkAPITampering()
│   │   └── timingDetect.js     # detectTimingAnomalies()
│   ├── security/
│   │   ├── injectionDetect.js  # detectInjections(), stopInjectionMonitoring()
│   │   ├── scriptInventory.js  # startScriptMonitoring(), stopScriptMonitoring(), getScriptInventory()
│   │   ├── headerCheck.js      # checkSecurityHeaders()
│   │   ├── policyReports.js    # listenForPolicyReports()
│   │   ├── honeypot.js         # createHoneypot()
│   │   ├── cspListener.js      # listenForCSPViolations()
│   │   └── storageCheck.js     # monitorStorage(), checkStorageIntegrity(), getCookieSnapshot(), checkCookieChanges()
│   ├── utils/                  # Internal helpers shared with server.js, not exported
│   └── transport/
│       ├── requestSigner.js    # createRequestSigner()
│       ├── encryption.js       # encryptTelemetry(), decryptTelemetry()
│       ├── nonce.js            # getNonce()
│       └── signing.js          # signPayload()
├── __tests__/
│   └── *.test.js               # Jest tests
├── test-browser/               # Runs the packed library in installed Chrome and Edge
├── test-d/                     # Type tests for index.d.ts and server.d.ts
├── tsconfig.json               # Used only by the type tests
├── .eslintrc.json
├── .prettierrc
├── package.json
├── readme.md
├── SECURITY.md
└── CODE_OF_CONDUCT.md
```

---

## Public API

All functions are re-exported from `src/index.js`. Import them directly or use `collectSecurityReport()` for a full aggregated check.

### Integrity

| Function | File | Description |
|---|---|---|
| `verifyBundleIntegrity(bundleUrl, expectedHash, onIntegrityFail?)` | `src/integrity/bundleCheck.js` | Fetches a bundle and compares its SHA-256 hash (plain hex, no prefix) to detect modifications |
| `generateSessionToken(userUniqueId, hashedIp, secret, timestampBucketSize?)` | `src/integrity/sessionToken.js` | Creates an HMAC-signed JWT-like session token binding user identity |

### Fingerprint

| Function | File | Description |
|---|---|---|
| `getDeviceFingerprint()` | `src/fingerprint/device.js` | Returns `{ fingerprintHash, components }` from device signals (screen, platform, timezone, etc.) |
| `startBehaviorMonitoring()` | `src/fingerprint/botDetect.js` | Starts tracking mouse and click events for bot detection |
| `stopBehaviorMonitoring()` | `src/fingerprint/botDetect.js` | Removes event listeners; recorded events are kept |
| `detectBot()` | `src/fingerprint/botDetect.js` | Returns `{ botLikely, signals }` — analyzes entropy, headless flags, click patterns |

### Visitor detection

| Function | File | Description |
|---|---|---|
| `startVisitorMonitoring()` / `stopVisitorMonitoring()` | `src/fingerprint/visitorDetect.js` | Records input counts and timings only, never key values or text |
| `detectVisitor()` | `src/fingerprint/visitorDetect.js` | Returns `{ verdict, scores, reasons, coverage }`. Must return `unknown` when evidence is thin; never claim proof of a human |

### Network

| Function | File | Description |
|---|---|---|
| `detectNetworkAPITampering(onTamperDetected?)` | `src/network/tamperDetect.js` | Checks `fetch`/`XMLHttpRequest` for `[native code]` to detect monkey-patching |
| `detectProxy(pingUrl)` | `src/network/proxyDetect.js` | Inspects response headers (X-Forwarded-For, CF-Ray, etc.) for proxy/VPN signatures |
| `detectTimingAnomalies(url, thresholds?)` | `src/network/timingDetect.js` | Uses Performance API to measure DNS/TTFB and flag MITM slowdowns |

### Security

| Function | File | Description |
|---|---|---|
| `detectInjections(allowedGlobals?, onDetection?)` | `src/security/injectionDetect.js` | MutationObserver that watches for unauthorized `<script>` tags and suspicious globals |
| `stopInjectionMonitoring()` | `src/security/injectionDetect.js` | Disconnects the MutationObserver, clears recorded scripts and callbacks |
| `listenForCSPViolations(callback)` | `src/security/cspListener.js` | Registers a `securitypolicyviolation` event listener |
| `monitorStorage(keys)` | `src/security/storageCheck.js` | Records SHA-256 checksums of the given localStorage keys |
| `checkStorageIntegrity()` | `src/security/storageCheck.js` | Returns `{ storageTampered, tamperedKeys }` for the monitored keys |
| `getCookieSnapshot()` | `src/security/storageCheck.js` | Returns the current `document.cookie` string |
| `checkCookieChanges(initialSnapshot)` | `src/security/storageCheck.js` | Returns `true` if cookies differ from a prior snapshot |
| `startScriptMonitoring(options?)` / `stopScriptMonitoring()` | `src/security/scriptInventory.js` | Records scripts and reports new or changed ones |
| `getScriptInventory()` | `src/security/scriptInventory.js` | Returns every script seen since monitoring started |
| `checkSecurityHeaders(url, expected)` | `src/security/headerCheck.js` | Lists missing or changed headers of a same-origin page |
| `listenForPolicyReports(callback)` | `src/security/policyReports.js` | Reports CSP, Trusted Types and Integrity-Policy violations; returns a stop function |
| `createHoneypot(form, options?)` | `src/security/honeypot.js` | Adds a hidden form field; returns `{ isTriggered, remove }` |

### Transport

| Function | File | Description |
|---|---|---|
| `createRequestSigner()` | `src/transport/requestSigner.js` | Signs requests with a non-extractable P-256 key kept in IndexedDB |
| `verifyRequestProof(options)`, `verifySignedPayload(...)` | `server.js` | Server-side verification. `consumeNonce` and `expectedThumbprint` must be passed explicitly |
| `signPayload(payload, secret)` | `src/transport/signing.js` | Signs a payload with HMAC-SHA256; uses sorted-key canonical JSON for determinism |
| `encryptTelemetry(payload, secret)` | `src/transport/encryption.js` | AES-256-GCM encryption with PBKDF2 key derivation (100k iterations), salt, IV, auth tag |
| `decryptTelemetry(encryptedData, secret)` | `src/transport/encryption.js` | Decrypts AES-256-GCM output from `encryptTelemetry` |
| `getNonce()` | `src/transport/nonce.js` | Returns `{ nonce }`, a new 16-byte random value (hex) on every call |

### Aggregated Report

```javascript
import { collectSecurityReport } from 'client-trace';

const report = await collectSecurityReport({
  bundleUrl: '/assets/main.js',          // URL to fetch and hash-check
  expectedBundleHash: '<hex sha-256>',   // Expected SHA-256 hash, no prefix
  pingUrl: '/api/ping',                  // URL used for proxy and timing checks
  userUniqueId: 'user-123',              // Used in session token generation
  hashedIp: 'hash-of-client-ip',        // Used in session token generation
  secret: 'your-shared-secret'          // HMAC secret for session tokens
});
```

`collectSecurityReport()` runs all checks and returns a single object with all findings.

---

## Runtime Requirements

- **No npm dependencies** — zero runtime dependencies
- **Browser-only** — all APIs are browser globals
- **Required browser APIs**: `crypto.subtle`, `fetch`, `XMLHttpRequest`, `performance`, `MutationObserver`, `localStorage`, `navigator`, `window`
- **Not compatible with Node.js** unless polyfills for the above are provided

---

## Tooling

| Tool | Config | Purpose |
|---|---|---|
| Jest 29 | `package.json` (`test` script) | Unit testing, with native ES modules enabled |
| TypeScript 7 | `tsconfig.json` | Checks `index.d.ts` through `test-d/` |
| ESLint 9 | `.eslintrc.json` | Linting — `eslint:recommended`, warns on `no-unused-vars` and `no-console` |
| Prettier 3 | `.prettierrc` | Formatting — 100-char width, 2-space indent, single quotes, trailing commas (ES5), semicolons |

Run tests:
```
npm test
npm run test:types
npm run test:browser
```

---

## Code Conventions

### Module pattern
Each submodule exports one or more named functions. Module-level variables (e.g., `mouseMovements`, `observer`, `storageChecksums`) hold state as closures — not classes, not globals.

### Async/sync split
Anything touching `crypto.subtle` or `fetch` is `async`. Behavioral monitoring (start/stop/detect) is synchronous except for hash operations inside detection.

### Error handling
`verifyBundleIntegrity`, `detectProxy` and `detectTimingAnomalies` catch failures and return a result with an `error` message. Other functions, including the crypto helpers, let errors reach the caller. `decryptTelemetry` must reject when authentication fails.

### Security patterns
- HMAC-SHA256 for signing (includes timestamp to prevent reuse)
- AES-256-GCM with PBKDF2 (100k iterations, random salt per encryption)
- Nonces are new on every call; the server must reject ones it has already seen
- Canonical JSON (keys sorted at every level) for deterministic signing — never sign raw `JSON.stringify`

### Behavioral limits
- At most 50 mouse movements and 50 click events are stored (memory bound)
- Entropy calculation groups movement angles into 0.1 radian buckets
- Rapid clicks defined as interval < 50ms

### Naming
- Exported functions: verb + noun, e.g. `detectBot`, `verifyBundleIntegrity`, `signPayload`
- Internal helpers: camelCase, e.g. `calculateEntropy`, `isNative`, `canonicalize`

---

## What to Avoid

- Do not add runtime npm dependencies — the zero-dependency constraint is intentional and important for security use cases.
- Do not use `Math.random()` for anything security-related — use `crypto.getRandomValues`.
- Do not break the ES module format — all files use `export`/`import`, no CommonJS.
- Do not use Node.js built-ins — this library runs in the browser. `server.js` is the only server code, and uses Web Crypto only.
- Do not add comments explaining what code does — only add a comment when the *why* is non-obvious (hidden constraint, workaround, subtle invariant).

---

## Testing Notes

Tests live in `__tests__/` and run with Jest. They cover encryption, signing, nonces, server verification, headers, visitor, injection and timing detection. `test-browser/` covers every exported function in real browsers. Jest runs in a Node.js environment, so browser-API-dependent functions require mocking (`window`, `crypto.subtle`, `fetch`, `navigator`, etc.) to be testable.

When adding tests:
- Mock browser globals at the top of the test file
- Test return shapes, not implementation details
- Keep tests co-located in `__tests__/` following the `*.test.js` naming convention

---

## Contribution & Governance

- PRs use the template at `.github/PULL_REQUEST_TEMPLATE.md`
- Bugs and features use templates in `.github/ISSUE_TEMPLATE/`
- See `CODE_OF_CONDUCT.md` and `SECURITY.md` for community and vulnerability disclosure guidelines
