// Type definitions for client-trace.
// Hand-written: update this file whenever an exported function in src/ changes.

// ---------------------------------------------------------------------------
// Integrity
// ---------------------------------------------------------------------------

export interface BundleIntegrityResult {
  integrityOk: boolean;
  /** Lowercase hex SHA-256 of the fetched bundle, or `null` if the check failed to run. */
  actualHash: string | null;
  /** Set only when the bundle could not be fetched or hashed. */
  error?: string;
}

export interface BundleIntegrityFailure {
  expected: string;
  actual: string;
  url: string;
}

/**
 * Fetches a bundle and compares its SHA-256 hash with the expected one.
 * @param expectedHash Lowercase hex digest, without a `sha256-` prefix.
 * @param onIntegrityFail Called on a hash mismatch. Not called when the fetch fails.
 */
export function verifyBundleIntegrity(
  bundleUrl: string,
  expectedHash: string,
  onIntegrityFail?: (failure: BundleIntegrityFailure) => void
): Promise<BundleIntegrityResult>;

export interface SessionTokenComponents {
  userUniqueId: string;
  hashedIp: string;
  userAgent: string;
  timeBucket: number;
}

export interface SessionTokenResult {
  /** `v1.<base64 JSON components>.<hex HMAC-SHA256 signature>` */
  sessionToken: string;
  components: SessionTokenComponents;
}

/**
 * Creates an HMAC-signed token bound to the user, hashed IP and user agent.
 * @param timestampBucketSize Time bucket size in ms. Defaults to 300000 (5 minutes).
 */
export function generateSessionToken(
  userUniqueId: string,
  hashedIp: string,
  secret: string,
  timestampBucketSize?: number
): Promise<SessionTokenResult>;

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

export type TamperedNetworkFunction =
  | 'fetch'
  | 'XMLHttpRequest.prototype.open'
  | 'XMLHttpRequest.prototype.send';

export interface NetworkTamperingResult {
  tampered: boolean;
  tamperedFunctions: TamperedNetworkFunction[];
}

/** Detects whether `fetch` or `XMLHttpRequest` have been monkey-patched. */
export function detectNetworkAPITampering(
  onTamperDetected?: (result: NetworkTamperingResult) => void
): NetworkTamperingResult;

export interface ProxyDetectionSuccess {
  proxyLikely: boolean;
  /** Every response header readable by the page, not only the proxy-related ones. */
  detectedHeaders: Record<string, string>;
  error?: undefined;
}

export interface ProxyDetectionFailure {
  proxyLikely: false;
  detectedHeaders?: undefined;
  error: string;
}

export type ProxyDetectionResult = ProxyDetectionSuccess | ProxyDetectionFailure;

/** Sends a HEAD request to `pingUrl` and looks for proxy headers in the response. */
export function detectProxy(pingUrl: string): Promise<ProxyDetectionResult>;

export interface TimingThresholds {
  /** Max DNS lookup time in ms. */
  dns: number;
  /** Max time to first byte in ms. */
  ttfb: number;
}

export interface TimingMetrics {
  totalDuration: number;
  /** Present only when a Resource Timing entry was found for the URL. */
  dns?: number;
  /** Present only when a Resource Timing entry was found for the URL. */
  ttfb?: number;
  /** Present only when a Resource Timing entry was found for the URL. */
  tcp?: number;
}

export interface TimingSuccess {
  anomaly: boolean;
  metrics: TimingMetrics;
  error?: undefined;
}

export interface TimingFailure {
  anomaly: false;
  metrics?: undefined;
  error: string;
}

export type TimingResult = TimingSuccess | TimingFailure;

/**
 * Measures network timing for a URL and flags unusually slow responses.
 * @param thresholds Replaces the defaults as a whole, so both values are required.
 *   Defaults to `{ dns: 100, ttfb: 200 }`.
 */
export function detectTimingAnomalies(
  url: string,
  thresholds?: TimingThresholds
): Promise<TimingResult>;

// ---------------------------------------------------------------------------
// Fingerprint
// ---------------------------------------------------------------------------

export interface DeviceFingerprintComponents {
  userAgent: string;
  language: string;
  languages: readonly string[];
  platform: string;
  hardwareConcurrency: number;
  /** Not available in every browser. */
  deviceMemory?: number;
  /** For example `1920x1080`. */
  screenResolution: string;
  colorDepth: number;
  /** IANA name, for example `Europe/Paris`. */
  timezone: string;
  touchSupport: boolean;
}

export interface DeviceFingerprintResult {
  /** Lowercase hex SHA-256 of the components. */
  fingerprintHash: string;
  components: DeviceFingerprintComponents;
}

/** Collects device signals and returns them with their hash. */
export function getDeviceFingerprint(): Promise<DeviceFingerprintResult>;

export interface BotSignals {
  /** Entropy of mouse movement angles. 0 when fewer than 5 movements were recorded. */
  entropy: number;
  rapidClicks: boolean;
  headless: boolean;
  /** Number of recorded mouse movements, at most 50. */
  movementCount: number;
}

export interface BotDetectionResult {
  botLikely: boolean;
  signals: BotSignals;
}

/** Starts recording mouse movements and clicks for `detectBot`. */
export function startBehaviorMonitoring(): void;

/** Stops recording. Events recorded so far are kept. */
export function stopBehaviorMonitoring(): void;

/** Analyzes the recorded behavior and headless-browser signs. */
export function detectBot(): BotDetectionResult;

export type VisitorVerdict = 'human-like' | 'automation' | 'ai-agent-like' | 'unknown';

export type VisitorReason =
  | 'webdriver-flag'
  | 'headless-browser'
  | 'automation-globals'
  | 'patched-webdriver'
  | 'platform-mismatch'
  | 'notification-mismatch'
  | 'clicks-without-movement'
  | 'instant-typing'
  | 'scripted-clicks'
  | 'natural-movement'
  | 'natural-typing';

export interface VisitorResult {
  verdict: VisitorVerdict;
  /** Rule-based scores from 0 to 1. They are not probabilities and do not add up to 1. */
  scores: { human: number; automation: number; aiAgent: number };
  reasons: VisitorReason[];
  /** How much input there was to judge. */
  coverage: 'low' | 'medium' | 'high';
}

/** Starts recording input counts and timings for `detectVisitor`. */
export function startVisitorMonitoring(): void;

/** Stops recording. What was recorded so far is kept. */
export function stopVisitorMonitoring(): void;

/** Estimates the visitor type. Do not block anyone on this result alone. */
export function detectVisitor(): Promise<VisitorResult>;

// ---------------------------------------------------------------------------
// Security
// ---------------------------------------------------------------------------

export interface InjectionDetection {
  type: 'script_injection';
  /** Script URL, or `inline` for scripts without one. */
  src: string;
}

export interface InjectionResult {
  extensionSuspected: boolean;
  /** Script URLs, or `inline`, added since monitoring started. Keeps updating. */
  injectedScripts: string[];
  suspiciousGlobals: string[];
}

/**
 * Checks for suspicious globals and starts watching the DOM for new scripts.
 *
 * Every call returns the scripts found since monitoring started, and each
 * `onDetection` callback stays active until `stopInjectionMonitoring` is called.
 * @param allowedGlobals Global names that should not be reported.
 */
export function detectInjections(
  allowedGlobals?: readonly string[],
  onDetection?: (detection: InjectionDetection) => void
): InjectionResult;

/** Stops monitoring and clears the recorded scripts and callbacks. */
export function stopInjectionMonitoring(): void;

export interface CSPViolationReport {
  blockedURI: string;
  violatedDirective: string;
  originalPolicy: string;
  sourceFile: string | null;
  lineNumber: number;
  columnNumber: number;
  statusCode: number;
  sample: string;
}

/** Calls `onViolation` for each CSP violation. The listener cannot be removed. */
export function listenForCSPViolations(onViolation: (report: CSPViolationReport) => void): void;

export interface StorageIntegrityResult {
  storageTampered: boolean;
  tamperedKeys: string[];
}

/** Records checksums of the given `localStorage` keys for `checkStorageIntegrity`. */
export function monitorStorage(keys: readonly string[]): Promise<void>;

/** Compares the keys passed to `monitorStorage` with their recorded checksums. */
export function checkStorageIntegrity(): Promise<StorageIntegrityResult>;

/** Returns the current `document.cookie` string. HttpOnly cookies are not included. */
export function getCookieSnapshot(): string;

/** Returns `true` if cookies differ from a snapshot taken with `getCookieSnapshot`. */
export function checkCookieChanges(initialSnapshot: string): boolean;

export interface Honeypot {
  /** `true` if the field has a value. Browser autofill can also cause this. */
  isTriggered(): boolean;
  remove(): void;
}

/** Adds a hidden field to a form. The default name is `website_url`. */
export function createHoneypot(form: HTMLFormElement, options?: { name?: string }): Honeypot;

export interface ScriptRecord {
  /** Absolute URL, or `null` for an inline script. */
  src: string | null;
  inline: boolean;
  /** `sha256-<base64>` for inline scripts, otherwise `null`. */
  hash: string | null;
  integrity: string | null;
  /** Milliseconds since the epoch. */
  firstSeen: number;
  /** `null` when no `allowed` list was given. */
  authorized: boolean | null;
}

export interface ScriptChange {
  /** `changed` means an existing script element received a different source. */
  type: 'added' | 'changed';
  script: ScriptRecord;
}

export type AllowedScript =
  | string
  | { src: string; integrity?: string; hash?: undefined }
  | { hash: string; src?: undefined; integrity?: undefined };

export interface ScriptMonitoringOptions {
  /** Authorized scripts. A URL may end with `/*`. */
  allowed?: readonly AllowedScript[];
  /** Called for scripts added or changed after monitoring started. */
  onChange?: (change: ScriptChange) => void;
}

/** Starts listing the scripts on the page. Calling it again restarts it. */
export function startScriptMonitoring(options?: ScriptMonitoringOptions): void;

/** Stops monitoring. The scripts found so far stay available. */
export function stopScriptMonitoring(): void;

/** Returns every script seen since monitoring started, including removed ones. */
export function getScriptInventory(): Promise<ScriptRecord[]>;

export interface SecurityHeaderResult {
  ok: boolean;
  missing: string[];
  changed: { name: string; actual: string }[];
  /** Set only when the page could not be checked. */
  error?: string;
}

/** Compares a same-origin page's headers with expected values. `true` accepts any value. */
export function checkSecurityHeaders(
  url: string,
  expected: Record<string, string | RegExp | true>
): Promise<SecurityHeaderResult>;

export interface PolicyReport {
  type: 'csp' | 'trusted-types' | 'integrity-policy';
  /** CSP directive, or the blocked resource type for Integrity-Policy. */
  directive: string;
  blockedURL: string;
  reportOnly: boolean;
  sourceFile: string | null;
  lineNumber: number;
  sample: string;
}

/** Reports CSP, Trusted Types and Integrity-Policy violations. Returns a stop function. */
export function listenForPolicyReports(callback: (report: PolicyReport) => void): () => void;

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

export interface SignedPayload<T = unknown> {
  payload: T;
  /** Time of signing in ms since the epoch. Part of the signed data. */
  timestamp: number;
  /** Lowercase hex HMAC-SHA256. */
  signature: string;
}

/**
 * Signs a JSON-serializable payload, together with a timestamp, using HMAC-SHA256.
 * Object key order does not affect the signature.
 */
export function signPayload<T>(payload: T, secret: string): Promise<SignedPayload<T>>;

/** AES-256-GCM output. Every field is base64. */
export interface EncryptedTelemetry {
  iv: string;
  ciphertext: string;
  authTag: string;
  salt: string;
}

/** Encrypts a JSON-serializable payload with AES-256-GCM and a PBKDF2-derived key. */
export function encryptTelemetry(payload: unknown, secret: string): Promise<EncryptedTelemetry>;

/**
 * Decrypts a payload. Rejects if the data was modified or the secret is wrong.
 * `T` is not checked at runtime.
 */
export function decryptTelemetry<T = unknown>(
  encryptedData: EncryptedTelemetry,
  secret: string
): Promise<T>;

export interface NonceResult {
  /** 16 random bytes as lowercase hex. */
  nonce: string;
}

/**
 * Generates a new random nonce on every call.
 * Replay protection also needs the server to reject nonces it has already seen.
 */
export function getNonce(): NonceResult;

export interface PublicKeyJwk {
  crv: 'P-256';
  kty: 'EC';
  x: string;
  y: string;
}

export interface RequestSigner {
  /** Save this on your server when the user signs in. */
  keyThumbprint: string;
  publicKey: PublicKeyJwk;
  /** `false` if the key could not be stored and is lost on reload. */
  persisted: boolean;
  /** Creates a single-use proof for one request. */
  sign(request: {
    method: string;
    url: string;
    body?: string | ArrayBuffer | ArrayBufferView;
  }): Promise<string>;
}

/** Creates a signer whose private key cannot be read by page code. Verify with `client-trace/server.js`. */
export function createRequestSigner(): Promise<RequestSigner>;

// ---------------------------------------------------------------------------
// Aggregated report
// ---------------------------------------------------------------------------

export interface SecurityReportConfig {
  /** Needs `expectedBundleHash` as well for the bundle check to run. */
  bundleUrl?: string;
  /** Lowercase hex SHA-256, without a `sha256-` prefix. */
  expectedBundleHash?: string;
  /** Enables the proxy and timing checks. */
  pingUrl?: string;
  /** Needs `hashedIp` and `secret` as well for a session token to be generated. */
  userUniqueId?: string;
  hashedIp?: string;
  secret?: string;
}

export interface SecurityReport {
  /** Present when `bundleUrl` and `expectedBundleHash` are set. */
  bundleIntegrity?: BundleIntegrityResult;
  networkTampering: NetworkTamperingResult;
  deviceFingerprint: DeviceFingerprintResult;
  /** Present when `userUniqueId`, `hashedIp` and `secret` are set. */
  sessionIntegrity?: SessionTokenResult;
  /** Present when `pingUrl` is set. */
  proxyDetection?: ProxyDetectionResult;
  scriptInjection: InjectionResult;
  botSignals: BotDetectionResult;
  /** Present when `pingUrl` is set. */
  timingAnomalies?: TimingResult;
  nonceInfo: NonceResult;
  storageTampering: StorageIntegrityResult;
  /** Present when `startVisitorMonitoring` was called. */
  visitor?: VisitorResult;
  /** Present when `startScriptMonitoring` was called. */
  scriptInventory?: ScriptRecord[];
}

/** Runs every available check and returns the combined results. */
export function collectSecurityReport(config?: SecurityReportConfig): Promise<SecurityReport>;
