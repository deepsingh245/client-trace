# client-trace

Bot detection, AI agent detection, device fingerprinting and client-side security for web apps. Zero dependencies, runs in the browser, TypeScript types included.

**[Try the live demo](https://client-trace-demo.vercel.app)** to see how the page sees you and to test each feature in your browser.

- **Estimate who is visiting:** human-like, scripted automation, AI-agent-like or unknown, with the reasons.
- **Watch the page:** new or changed scripts, missing security headers, and CSP, Trusted Types and Integrity-Policy violations.
- **Sign requests without a shared secret:** the private key stays in the browser and can't be read by page code. A server helper verifies the signatures.
- **Check integrity:** bundle hashes, patched `fetch`/`XHR`, storage and cookie changes.

## Installation

```bash
npm install client-trace
```

## Quick Start

```javascript
import { startVisitorMonitoring, detectVisitor } from 'client-trace';

// On page load
startVisitorMonitoring();

// Later, before a sensitive action
const { verdict, reasons, coverage } = await detectVisitor();

if (verdict === 'automation' || verdict === 'ai-agent-like') {
  console.log('Ask for extra verification:', reasons, coverage);
}
```

## What It Can and Cannot Tell You

No browser library can reliably prove that a visitor is human. Whoever controls the browser can fake anything this library reads.

- Treat every result as a hint for extra checks, not as a reason to block someone on its own.
- `unknown` is a normal result. It means there isn't enough evidence, not that something is wrong.
- Agents that move the real mouse, or run as an extension in someone's own browser, can look human.
- An AI agent that drives an ordinary automated browser is reported as `automation`.
- Some assistive tools and password managers may produce agent-like input.
- We publish no accuracy figure, because this hasn't been measured on real traffic.

### Compared With Other Open-Source Libraries

Based on each project's README in December 2026:

| | client-trace | [BotD](https://github.com/fingerprintjs/botd) | [FPScanner](https://github.com/antoinevastel/fpscanner) |
|---|---|---|---|
| Automation tools | Basic checks | Yes, more tools | Yes, more signals |
| AI agent signals | Yes, from input behavior | Paid API only | Not listed |
| `unknown` result with reasons | Yes | Not listed | Not listed |
| Script and header monitoring | Yes | No | No |
| Request signing | Yes | No | No |

If you only need to identify automation tools, BotD and FPScanner check more signals.

### Privacy

`startVisitorMonitoring` is opt-in. It keeps only counts, timings and the last click position in memory. It doesn't store which keys were pressed or what was typed, and sends nothing anywhere.

In the EU, reading device details or behavior can require consent, even for security. Check this for your site before collecting or sending results, especially with `getDeviceFingerprint`.

## Usage

### Aggregated Report

`collectSecurityReport` runs all checks at once. It also includes `visitor` and `scriptInventory` if you started that monitoring.

```javascript
import { collectSecurityReport } from 'client-trace';

const config = {
  bundleUrl: '/assets/main.js',
  expectedBundleHash: 'your-64-character-hex-sha256', // Optional, hex without a prefix
  pingUrl: '/api/ping', // For proxy/timing detection
  userUniqueId: 'user-123', // For session token
  hashedIp: 'hash-of-ip', // Provided by server
  secret: 'your-shared-secret' // For session token
};

collectSecurityReport(config).then(report => {
  console.log('Security Report:', report);
  // Send report to your server
});
```

### Modular Usage

You can also import and use individual modules as needed.

#### 1. Bundle Integrity

##### `verifyBundleIntegrity(bundleUrl, expectedHash, onIntegrityFail?)`

Fetches your client bundle and compares its SHA-256 hash with a known good hash.

**Parameters:**
- `bundleUrl` (string): URL to the JavaScript bundle file (e.g., `/assets/main.js`)
- `expectedHash` (string): Expected SHA-256 hash as lowercase hex, without a `sha256-` prefix
- `onIntegrityFail` (function, optional): Called with `{ expected, actual, url }` when the hashes differ. Not called when the bundle can't be fetched

**Returns:** Promise resolving to an object:
```javascript
{
  integrityOk: boolean,       // true if the hash matches
  actualHash: string | null,  // SHA-256 hash (hex) of the bundle, null if the check could not run
  error?: string              // Set only if the bundle could not be fetched or hashed
}
```

**Example:**
```javascript
import { verifyBundleIntegrity } from 'client-trace';

const expectedHash = 'your-64-character-hex-sha256';
const result = await verifyBundleIntegrity('/assets/main.js', expectedHash);

if (result.error) {
  console.error('Could not check the bundle:', result.error);
} else if (!result.integrityOk) {
  console.error('Bundle has been modified. Actual hash:', result.actualHash);
}
```

---

##### `generateSessionToken(userUniqueId, hashedIp, secret, timestampBucketSize?)`

Creates an HMAC-SHA256 signed token that binds a user to their hashed IP address and user agent.

**Parameters:**
- `userUniqueId` (string): Unique identifier for the user
- `hashedIp` (string): Hash of the user's IP, computed by your server
- `secret` (string): Shared secret used for signing
- `timestampBucketSize` (number, optional): Size of the time bucket in milliseconds (default: `300000`, 5 minutes)

The token has no expiry field. It contains `timeBucket`, which is the current time divided by the bucket size and rounded down, so your server can reject tokens from old buckets.

**Returns:** Promise resolving to an object:
```javascript
{
  sessionToken: string,       // "v1.<base64 JSON components>.<hex signature>"
  components: {
    userUniqueId: string,
    hashedIp: string,
    userAgent: string,
    timeBucket: number
  }
}
```

**Example:**
```javascript
import { generateSessionToken } from 'client-trace';

const { sessionToken } = await generateSessionToken(
  'user-456',
  'hash-of-ip-from-server',
  'your-shared-secret'
);

fetch('/api/secure-endpoint', {
  headers: { 'X-Session-Token': sessionToken }
});
```

---

#### 2. Network Tampering Detection

##### `detectNetworkAPITampering(onTamperDetected?)`

Checks whether `fetch` or `XMLHttpRequest` have been monkey-patched. Browser extensions can cause this, but so can legitimate monitoring tools.

**Parameters:**
- `onTamperDetected` (function, optional): Called with the result when tampering is found

**Returns:** An object:
```javascript
{
  tampered: boolean,
  tamperedFunctions: string[]  // Any of 'fetch', 'XMLHttpRequest.prototype.open', 'XMLHttpRequest.prototype.send'
}
```

**Example:**
```javascript
import { detectNetworkAPITampering } from 'client-trace';

const result = detectNetworkAPITampering();

if (result.tampered) {
  console.warn('Modified network functions:', result.tamperedFunctions);
}
```

---

##### `detectProxy(pingUrl)`

Sends a `HEAD` request and looks for proxy-related response headers: `via`, `x-forwarded-for`, `x-cache`, `x-varnish`, `x-bluecoat-via`, `cf-ray` and `fastly-client-ip`. A CDN in front of your own server also sets some of these.

**Parameters:**
- `pingUrl` (string): Endpoint to request (e.g., `/api/ping`)

**Returns:** Promise resolving to an object:
```javascript
{
  proxyLikely: boolean,       // true if any proxy header was found
  detectedHeaders?: object,   // All readable response headers. Missing if the request failed
  error?: string              // Set only if the request failed
}
```

**Example:**
```javascript
import { detectProxy } from 'client-trace';

const result = await detectProxy('/api/ping');

if (result.error) {
  console.error('Proxy check failed:', result.error);
} else if (result.proxyLikely) {
  console.warn('Proxy headers found:', result.detectedHeaders);
}
```

---

##### `detectTimingAnomalies(url, thresholds?)`

Sends one `HEAD` request and flags it if DNS lookup or time to first byte is unusually slow.

**Parameters:**
- `url` (string): URL to measure, absolute or relative
- `thresholds` (object, optional): Replaces the defaults as a whole, so pass both values
  - `dns` (number): Max DNS lookup time in milliseconds (default: `100`)
  - `ttfb` (number): Max time to first byte in milliseconds (default: `200`)

If no timing entry is found, the total duration is compared with `dns + ttfb + 50` instead.

**Returns:** Promise resolving to an object:
```javascript
{
  anomaly: boolean,
  metrics?: {                 // Missing if the request failed
    totalDuration: number,    // Milliseconds
    dns?: number,             // dns, ttfb and tcp are set only when a timing entry was found
    ttfb?: number,
    tcp?: number
  },
  error?: string              // Set only if the request failed
}
```

**Example:**
```javascript
import { detectTimingAnomalies } from 'client-trace';

const timing = await detectTimingAnomalies('/api/ping', { dns: 150, ttfb: 500 });

if (timing.anomaly) {
  console.warn('Slow network timing:', timing.metrics);
}
```

---

#### 3. Device Fingerprinting

##### `getDeviceFingerprint()`

Collects device and browser signals and hashes them.

**Parameters:** None

**Returns:** Promise resolving to an object:
```javascript
{
  fingerprintHash: string,          // SHA-256 hash (hex) of the components
  components: {
    userAgent: string,
    language: string,               // e.g., "en-US"
    languages: string[],
    platform: string,               // e.g., "Win32", "MacIntel"
    hardwareConcurrency: number,    // Number of logical CPU cores
    deviceMemory?: number,          // Approximate RAM in GB, not available in every browser
    screenResolution: string,       // e.g., "1920x1080"
    colorDepth: number,             // e.g., 24
    timezone: string,               // e.g., "Europe/Paris"
    touchSupport: boolean
  }
}
```

**Example:**
```javascript
import { getDeviceFingerprint } from 'client-trace';

const { fingerprintHash, components } = await getDeviceFingerprint();

console.log('Device fingerprint:', fingerprintHash);
console.log('Screen resolution:', components.screenResolution);
```

---

#### 4. Bot and AI Agent Detection

##### `startVisitorMonitoring()` and `stopVisitorMonitoring()`

Start and stop recording input counts and timings for `detectVisitor`. Starting again clears the earlier recording. Stopping keeps it.

---

##### `detectVisitor()`

Estimates what kind of visitor produced the recorded input. Read [what it can and cannot tell you](#what-it-can-and-cannot-tell-you) first.

**Returns:** Promise resolving to an object:
```javascript
{
  verdict: 'human-like' | 'automation' | 'ai-agent-like' | 'unknown',
  scores: { human: number, automation: number, aiAgent: number }, // 0 to 1, not probabilities
  reasons: string[],
  coverage: 'low' | 'medium' | 'high'                             // How much input there was to judge
}
```

| Reason | Meaning |
|---|---|
| `webdriver-flag`, `headless-browser`, `automation-globals` | The browser says it is automated. Any one gives `automation` |
| `patched-webdriver`, `platform-mismatch`, `notification-mismatch` | Browser details contradict each other. Two give `automation` |
| `clicks-without-movement` | The mouse jumped between clicks. Needs at least three mouse clicks |
| `instant-typing` | Keys under 10 ms apart, or text inserted in one block |
| `scripted-clicks` | Clicks made by code. Weak, because your own page may do this |
| `natural-movement`, `natural-typing` | Continuous movement or varied typing rhythm |

`ai-agent-like` needs both `clicks-without-movement` and `instant-typing`. Visitors who only use touch usually get `unknown`.

---

##### `startBehaviorMonitoring()`

Records input for the older `detectBot`. For new projects, use `startVisitorMonitoring` and `detectVisitor`.

Starts recording mouse movements and clicks, keeping the latest 50 of each. Call it early in the page lifecycle, because `detectBot` can only analyze what has been recorded.

**Parameters:** None

**Returns:** Nothing

---

##### `stopBehaviorMonitoring()`

Stops recording. Events recorded so far are kept.

**Parameters:** None

**Returns:** Nothing

---

##### `detectBot()`

Analyzes the recorded behavior and checks for signs of a headless browser. `botLikely: false` can also mean that there was too little input to judge.

**Parameters:** None

**Returns:** An object:
```javascript
{
  botLikely: boolean,
  signals: {
    entropy: number,          // Randomness of mouse direction (low = bot-like), 0 with fewer than 5 movements
    rapidClicks: boolean,     // true if more than 3 clicks came less than 50 ms after the previous one
    headless: boolean,        // true if the browser looks automated
    movementCount: number     // Recorded mouse movements, at most 50
  }
}
```

**Example:**
```javascript
import { startBehaviorMonitoring, stopBehaviorMonitoring, detectBot } from 'client-trace';

// On page load
startBehaviorMonitoring();

// Later, before a sensitive action
document.getElementById('submitBtn').addEventListener('click', () => {
  const { botLikely, signals } = detectBot();

  if (botLikely) {
    console.warn('Bot-like behavior detected:', signals);
  }

  stopBehaviorMonitoring();
});
```

---

#### 5. Security Monitoring

##### `startScriptMonitoring({ allowed?, onChange? })`

Lists the scripts on the page and reports new or changed ones. Useful for spotting card skimmers and unexpected third-party code.

**Parameters:**
- `allowed` (array, optional): Authorized scripts. Each entry is a URL, a URL ending in `/*`, `{ src, integrity }`, or `{ hash }` for an inline script (`sha256-<base64>`, as in CSP)
- `onChange` (function, optional): Called with `{ type, script }` for scripts found after monitoring started. `type` is `'added'` or `'changed'`

**Returns:** Nothing. Use `stopScriptMonitoring()` to stop.

---

##### `getScriptInventory()`

Returns every script seen since `startScriptMonitoring`, including ones that were removed.

**Returns:** Promise resolving to an array of objects:
```javascript
{
  src: string | null,             // Absolute URL, null for inline scripts
  inline: boolean,
  hash: string | null,            // Inline scripts only
  integrity: string | null,
  firstSeen: number,              // ms since the epoch
  authorized: boolean | null      // null if no allowed list was given
}
```

**Example:**
```javascript
import { startScriptMonitoring, getScriptInventory } from 'client-trace';

startScriptMonitoring({
  allowed: ['/assets/app.js', 'https://js.stripe.com/*'],
  onChange: ({ type, script }) => {
    if (!script.authorized) console.warn(`Unauthorized script ${type}:`, script.src || script.hash);
  }
});

const scripts = await getScriptInventory();
```

This detects scripts but doesn't block them. Use a Content Security Policy for that. It can miss scripts that ran and removed themselves before monitoring started, and scripts inside shadow DOM or frames.

---

##### `checkSecurityHeaders(url, expected)`

Fetches a same-origin page and compares its headers with the values you expect.

**Parameters:**
- `url` (string): Same-origin page to check
- `expected` (object): Header names with a string (exact match), a `RegExp`, or `true` (any value)

**Returns:** Promise resolving to an object:
```javascript
{
  ok: boolean,
  missing: string[],
  changed: { name: string, actual: string }[],
  error?: string                  // Set only if the page could not be checked
}
```

**Example:**
```javascript
import { checkSecurityHeaders } from 'client-trace';

const result = await checkSecurityHeaders('/checkout', {
  'content-security-policy': /script-src 'self'/,
  'strict-transport-security': true
});
```

> **PCI DSS:** Script inventory and header checks can support requirements 6.4.3 and 11.6.1 for payment pages. They don't make a site compliant on their own. You still need written justifications, alerts and a process for handling them.

---

##### `listenForPolicyReports(callback)`

Reports CSP, Trusted Types and Integrity-Policy violations in one format. Your server must set those policies in its HTTP headers. Integrity-Policy reports need a browser with `ReportingObserver`.

**Parameters:**
- `callback` (function): Receives each violation:

```javascript
{
  type: 'csp' | 'trusted-types' | 'integrity-policy',
  directive: string,
  blockedURL: string,
  reportOnly: boolean,
  sourceFile: string | null,
  lineNumber: number,
  sample: string
}
```

**Returns:** A function that stops listening

---

##### `createHoneypot(form, { name? })`

Adds a hidden text field that people don't see but simple bots often fill in. The field is submitted with the form, so your server can check it too.

**Parameters:**
- `form` (HTMLFormElement): The form to protect
- `name` (string, optional): Field name (default: `website_url`)

**Returns:** An object with `isTriggered()` and `remove()`

Browser autofill can also fill the field, so don't reject a form for this reason alone.

---

##### `detectInjections(allowedGlobals?, onDetection?)`

Checks for global variables that browser extensions often add, and starts watching the DOM for new `<script>` tags.

**Parameters:**
- `allowedGlobals` (string[], optional): Names that should not be reported. The names checked are `chrome`, `browser`, `safari`, `firefox` and `__REACT_DEVTOOLS_GLOBAL_HOOK__`. Chrome defines `chrome` itself, so you will usually want to allow it
- `onDetection` (function, optional): Called with `{ type: 'script_injection', src }` for each new script. `src` is `'inline'` for scripts without a URL

**Returns:** An object:
```javascript
{
  extensionSuspected: boolean,    // true if any suspicious global was found
  injectedScripts: string[],      // Script URLs or 'inline'
  suspiciousGlobals: string[]
}
```

`injectedScripts` starts empty and fills up as scripts are added. Every call, including the one inside `collectSecurityReport`, returns the scripts found since monitoring started. Callbacks stay active until you call `stopInjectionMonitoring`.

**Example:**
```javascript
import { detectInjections } from 'client-trace';

const result = detectInjections(['chrome'], ({ src }) => {
  console.warn('New script added to the page:', src);
});

if (result.extensionSuspected) {
  console.warn('Suspicious globals:', result.suspiciousGlobals);
}
```

---

##### `stopInjectionMonitoring()`

Stops the watcher started by `detectInjections`, and clears the recorded scripts and callbacks.

**Parameters:** None

**Returns:** Nothing

---

##### `listenForCSPViolations(onViolation)`

Calls a function for each Content Security Policy (CSP) violation. The listener stays active until the page is unloaded.

**Parameters:**
- `onViolation` (function): Receives the violation details:

```javascript
{
  blockedURI: string,
  violatedDirective: string,      // e.g., 'script-src'
  originalPolicy: string,
  sourceFile: string | null,
  lineNumber: number,
  columnNumber: number,
  statusCode: number,
  sample: string
}
```

**Returns:** Nothing

**Example:**
```javascript
import { listenForCSPViolations } from 'client-trace';

listenForCSPViolations((violation) => {
  console.warn(`${violation.violatedDirective} blocked ${violation.blockedURI}`);

  fetch('/api/csp-violations', {
    method: 'POST',
    body: JSON.stringify(violation)
  });
});
```

---

##### `monitorStorage(keys)`

Records a checksum for each given `localStorage` key, for `checkStorageIntegrity` to compare against later. Call it again after your own code changes a monitored key.

**Parameters:**
- `keys` (string[]): `localStorage` keys to monitor

**Returns:** Promise that resolves when the checksums are recorded

---

##### `checkStorageIntegrity()`

Checks whether any key passed to `monitorStorage` has changed. If no keys are monitored, it reports no tampering.

**Parameters:** None

**Returns:** Promise resolving to an object:
```javascript
{
  storageTampered: boolean,
  tamperedKeys: string[]          // Monitored keys whose value changed
}
```

**Example:**
```javascript
import { monitorStorage, checkStorageIntegrity } from 'client-trace';

await monitorStorage(['authToken', 'userRole']);

// Later
const { storageTampered, tamperedKeys } = await checkStorageIntegrity();

if (storageTampered) {
  console.error('Changed keys:', tamperedKeys);
}
```

---

##### `getCookieSnapshot()` and `checkCookieChanges(initialSnapshot)`

`getCookieSnapshot` returns the current `document.cookie` string. `checkCookieChanges` returns `true` if the cookies differ from that snapshot. HttpOnly cookies are not visible to scripts and can't be checked.

**Example:**
```javascript
import { getCookieSnapshot, checkCookieChanges } from 'client-trace';

const snapshot = getCookieSnapshot();

// Later
if (checkCookieChanges(snapshot)) {
  console.warn('Cookies have changed');
}
```

---

#### 6. Secure Transport

> **Warning:** Users can read any `secret` you ship in browser code, and can then forge signatures and session tokens or decrypt data. Have your server issue a short-lived secret for each session, and don't rely on these signatures as the only proof that a request is genuine.

##### `createRequestSigner()`

Signs requests with a private key that is created in the browser and can't be read by page code. **Use this instead of a shared `secret` for new projects.**

**Returns:** Promise resolving to an object:
```javascript
{
  keyThumbprint: string,          // Save this on your server at sign-in
  publicKey: object,
  persisted: boolean,             // false if the key is lost on reload, for example in some private windows
  sign: ({ method, url, body }) => Promise<string>
}
```

**In the browser:**
```javascript
import { createRequestSigner } from 'client-trace';

const signer = await createRequestSigner();
const body = JSON.stringify({ amount: 100 });
const proof = await signer.sign({ method: 'POST', url: '/api/transfer', body });

await fetch('/api/transfer', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'X-Request-Proof': proof },
  body
});
```

**On the server** (Node.js 20+ or an edge runtime):
```javascript
import { verifyRequestProof } from 'client-trace/server.js';

const result = await verifyRequestProof({
  proof: request.headers['x-request-proof'],
  method: request.method,
  url: 'https://example.com/api/transfer',       // Full public URL
  body: rawBody,                                 // Before JSON parsing
  expectedThumbprint: session.keyThumbprint,     // Saved at sign-in
  consumeNonce: async (nonce, expiresAt) =>      // Must return true only the first time
    (await redis.set(`nonce:${nonce}`, '1', { NX: true, PXAT: expiresAt })) === 'OK'
});

if (!result.valid) console.warn('Rejected:', result.reason);
```

- **Register the key at sign-in.** Send a proof with the login request, verify it with `expectedThumbprint: null`, and save `result.thumbprint` in the session. Without this, a proof only shows that some key signed the request.
- Proofs expire after 60 seconds by default (`maxAgeSeconds`), so the visitor's clock must be roughly right.
- A malicious script on your page can't copy the key, but it can still use it while the page is open.

---

##### `verifySignedPayload(signed, secret, { consumeNonce, maxAgeSeconds? })`

Server helper for `signPayload`, imported from `client-trace/server.js`. It checks the signature, the age (300 seconds by default) and `payload.nonce`. Pass `consumeNonce: false` to skip the replay check.

**Returns:** Promise resolving to `{ valid: true }` or `{ valid: false, reason }`

---

##### `signPayload(payload, secret)`

Signs data using HMAC-SHA256 so that your server can detect changes made in transit.

**Parameters:**
- `payload` (any JSON-serializable value): Data to sign
- `secret` (string): Shared secret

**Returns:** Promise resolving to an object:
```javascript
{
  payload: any,                   // The original payload
  timestamp: number,              // When it was signed, in ms since the epoch
  signature: string               // HMAC-SHA256 signature (hex)
}
```

**Example:**
```javascript
import { signPayload } from 'client-trace';

const signed = await signPayload({ userId: '12345', action: 'login' }, 'your-shared-secret');

fetch('/api/secure-action', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(signed)
});
```

To verify on the server, use `verifySignedPayload` from `client-trace/server.js`. In other languages, sort the object keys at every level (keep array order), serialize the payload with `JSON.stringify`, append `timestamp`, and compute the HMAC-SHA256 of that string.

> **Changed in 2.1.0:** Earlier versions sorted only top-level keys and encoded top-level arrays differently. Update server-side verification if you sign nested objects or arrays. Signatures of flat objects are unchanged.

---

##### `encryptTelemetry(payload, secret)`

Encrypts data using AES-256-GCM. The key is derived from the secret with PBKDF2 (SHA-256, 100,000 iterations) and a random salt.

**Parameters:**
- `payload` (any JSON-serializable value): Data to encrypt
- `secret` (string): Shared secret

**Returns:** Promise resolving to an object. All fields are base64:
```javascript
{
  iv: string,                     // Initialization vector (12 bytes)
  ciphertext: string,             // Encrypted payload, without the authentication tag
  authTag: string,                // Authentication tag (16 bytes)
  salt: string                    // PBKDF2 salt (16 bytes)
}
```

**Example:**
```javascript
import { encryptTelemetry } from 'client-trace';

const encrypted = await encryptTelemetry({ event: 'user-action' }, 'your-shared-secret');

fetch('/api/telemetry', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(encrypted)
});
```

To decrypt on the server, derive a 32-byte key from the secret and `salt` with the PBKDF2 settings above, then decrypt `ciphertext` with `iv` and `authTag`.

---

##### `decryptTelemetry(encryptedData, secret)`

Decrypts data in the browser.

**Parameters:**
- `encryptedData` (object): An object in the format returned by `encryptTelemetry`
- `secret` (string): The secret used for encryption

**Returns:** Promise resolving to the original payload. It rejects if the data was modified or the secret is wrong.

**Example:**
```javascript
import { decryptTelemetry } from 'client-trace';

const response = await fetch('/api/telemetry/config');
const encrypted = await response.json(); // { iv, ciphertext, authTag, salt }

const config = await decryptTelemetry(encrypted, 'your-shared-secret');
```

---

##### `getNonce()`

Generates a new random nonce on every call, so your server can recognize a repeated request.

**Parameters:** None

**Returns:** An object:
```javascript
{
  nonce: string                   // 16 random bytes (hex)
}
```

**Example:**
```javascript
import { getNonce, signPayload } from 'client-trace';

// Put the nonce inside the signed payload so it can't be swapped for another one
const { nonce } = getNonce();
const signed = await signPayload({ action: 'login', nonce }, 'your-shared-secret');

fetch('/api/secure-action', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(signed)
});
```

The nonce doesn't stop replays by itself. After verifying the signature, your server must reject old timestamps and any nonce it has already seen.

> **Changed in 2.1.0:** Earlier versions stored the nonce in `localStorage`, reused it for 24 hours and returned a `rotated` field.

### TypeScript

Type definitions are included, so no `@types` package is needed. Result and config types are exported too:

```typescript
import { collectSecurityReport } from 'client-trace';
import type { SecurityReport, SecurityReportConfig } from 'client-trace';

const config: SecurityReportConfig = { pingUrl: '/api/ping' };
const report: SecurityReport = await collectSecurityReport(config);

if (report.proxyDetection?.proxyLikely) {
  console.warn('Proxy headers found');
}
```

The library uses browser APIs, so your `tsconfig.json` needs `"dom"` in `lib` if you set `lib` yourself.

## Modules Overview

| Category | Module | Description |
|----------|--------|-------------|
| **Integrity** | `verifyBundleIntegrity` | Checks if the script file matches expected hash. |
| | `generateSessionToken` | Creates a signed token binding user to IP/UA. |
| **Network** | `detectNetworkAPITampering` | Checks if `fetch` or `XHR` are native code. |
| | `detectProxy` | Inspects headers for proxy signatures. |
| | `detectTimingAnomalies` | Measures DNS/TTFB to find MITM delays. |
| **Fingerprint** | `getDeviceFingerprint` | Hashes non-unique signals (screen, OS, timezone). |
| | `startBehaviorMonitoring` / `stopBehaviorMonitoring` | Starts and stops recording mouse moves and clicks. |
| | `detectVisitor` | Estimates human-like, automation, AI-agent-like or unknown. |
| | `detectBot` | Analyzes entropy of mouse moves and clicks. |
| **Security** | `detectInjections` | Monitors DOM for new `<script>` tags. |
| | `stopInjectionMonitoring` | Stops watching for new `<script>` tags. |
| | `startScriptMonitoring` / `getScriptInventory` | Lists scripts and reports new or changed ones. |
| | `checkSecurityHeaders` | Finds missing or changed security headers. |
| | `listenForPolicyReports` | Reports CSP, Trusted Types and Integrity-Policy violations. |
| | `createHoneypot` | Adds a hidden field that simple bots fill in. |
| | `listenForCSPViolations` | Captures CSP violation events. |
| | `monitorStorage` | Records checksums of `localStorage` keys. |
| | `checkStorageIntegrity` | Checks whether monitored `localStorage` keys have changed. |
| | `getCookieSnapshot` / `checkCookieChanges` | Detects changes to readable cookies. |
| **Transport** | `createRequestSigner` | Signs requests with a private key that page code cannot read. |
| | `signPayload` | Signs data with HMAC-SHA256. |
| | `encryptTelemetry` | Encrypts data with AES-GCM. |
| | `decryptTelemetry` | Decrypts data from `encryptTelemetry`. |
| | `getNonce` | Generates a new random nonce on every call. |

## License

ISC

---

## Contributing

Contributions are welcome!
Feel free to open issues for bugs, feature requests, or documentation improvements.

If you’d like to contribute code:
1. Fork the repository
2. Create a new branch
3. Make your changes
4. Open a pull request

## Development

```bash
npm install
npm test
npm run test:types
npm run test:browser   # Needs Chrome or Edge, and Node.js 22+
```
