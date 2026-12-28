// Type-level tests, checked with `npm run test:types`. This file is never executed.
import {
  checkCookieChanges,
  checkStorageIntegrity,
  checkSecurityHeaders,
  collectSecurityReport,
  createHoneypot,
  createRequestSigner,
  decryptTelemetry,
  detectBot,
  detectInjections,
  detectNetworkAPITampering,
  detectProxy,
  detectTimingAnomalies,
  detectVisitor,
  encryptTelemetry,
  generateSessionToken,
  getCookieSnapshot,
  getDeviceFingerprint,
  getNonce,
  getScriptInventory,
  listenForCSPViolations,
  listenForPolicyReports,
  monitorStorage,
  signPayload,
  startBehaviorMonitoring,
  startScriptMonitoring,
  startVisitorMonitoring,
  stopBehaviorMonitoring,
  stopInjectionMonitoring,
  stopScriptMonitoring,
  stopVisitorMonitoring,
  verifyBundleIntegrity,
} from '../index.js';
import type { ScriptRecord, SecurityReport, SecurityReportConfig, VisitorVerdict } from '../index.js';

type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;

/** Fails to compile unless the value's type is exactly `Expected`. */
declare function expectType<Expected>(): <Actual>(
  value: Actual,
  ...match: Equal<Actual, Expected> extends true ? [] : [never]
) => void;

// Integrity
const bundle = await verifyBundleIntegrity('/main.js', 'abc', ({ expected, actual, url }) => {
  expectType<string>()(expected);
  expectType<string>()(actual);
  expectType<string>()(url);
});
expectType<boolean>()(bundle.integrityOk);
expectType<string | null>()(bundle.actualHash);
expectType<string | undefined>()(bundle.error);
// @ts-expect-error expectedHash is required
verifyBundleIntegrity('/main.js');

const session = await generateSessionToken('user', 'ip', 'secret', 60000);
expectType<string>()(session.sessionToken);
expectType<number>()(session.components.timeBucket);
// @ts-expect-error secret is required
generateSessionToken('user', 'ip');

// Network
const tampering = detectNetworkAPITampering((result) => {
  expectType<boolean>()(result.tampered);
});
expectType<boolean>()(tampering.tampered);
detectNetworkAPITampering();

const proxy = await detectProxy('/ping');
expectType<boolean>()(proxy.proxyLikely);
// @ts-expect-error detectedHeaders is missing when the request failed
proxy.detectedHeaders.via;
if (proxy.error === undefined) {
  expectType<Record<string, string>>()(proxy.detectedHeaders);
} else {
  expectType<string>()(proxy.error);
}

const timing = await detectTimingAnomalies('/ping', { dns: 50, ttfb: 100 });
if (timing.metrics) {
  expectType<number>()(timing.metrics.totalDuration);
  expectType<number | undefined>()(timing.metrics.dns);
} else {
  expectType<string>()(timing.error);
}
detectTimingAnomalies('/ping');
// @ts-expect-error a partial thresholds object would disable a check
detectTimingAnomalies('/ping', { dns: 50 });

// Fingerprint
const fingerprint = await getDeviceFingerprint();
expectType<string>()(fingerprint.fingerprintHash);
expectType<number | undefined>()(fingerprint.components.deviceMemory);

expectType<void>()(startBehaviorMonitoring());
expectType<void>()(stopBehaviorMonitoring());

const bot = detectBot();
expectType<boolean>()(bot.botLikely);
expectType<number>()(bot.signals.entropy);
expectType<boolean>()(bot.signals.rapidClicks);

// Security
const injections = detectInjections(['chrome'], (detection) => {
  expectType<'script_injection'>()(detection.type);
  expectType<string>()(detection.src);
});
expectType<string[]>()(injections.injectedScripts);
detectInjections();
expectType<void>()(stopInjectionMonitoring());

listenForCSPViolations((report) => {
  expectType<string>()(report.violatedDirective);
  expectType<number>()(report.lineNumber);
});

expectType<void>()(await monitorStorage(['token']));
// @ts-expect-error keys is required
monitorStorage();
const storage = await checkStorageIntegrity();
expectType<boolean>()(storage.storageTampered);
expectType<string[]>()(storage.tamperedKeys);

const cookies = getCookieSnapshot();
expectType<string>()(cookies);
expectType<boolean>()(checkCookieChanges(cookies));

// Transport
const signed = await signPayload({ event: 'login' }, 'secret');
expectType<string>()(signed.payload.event);
expectType<number>()(signed.timestamp);
expectType<string>()(signed.signature);

const encrypted = await encryptTelemetry({ event: 'login' }, 'secret');
expectType<string>()(encrypted.authTag);
expectType<unknown>()(await decryptTelemetry(encrypted, 'secret'));
expectType<{ event: string }>()(await decryptTelemetry<{ event: string }>(encrypted, 'secret'));
// @ts-expect-error takes the encrypted object, not separate fields
decryptTelemetry(encrypted.ciphertext, encrypted.iv, encrypted.authTag, 'secret');

const nonce = getNonce();
expectType<string>()(nonce.nonce);
// @ts-expect-error removed in 2.1.0
nonce.rotated;

// Aggregated report
const config: SecurityReportConfig = { pingUrl: '/ping' };
const report = await collectSecurityReport(config);
expectType<SecurityReport>()(report);
expectType<boolean>()(report.botSignals.botLikely);
expectType<boolean | undefined>()(report.proxyDetection?.proxyLikely);
// @ts-expect-error only present when a bundle URL and hash are configured
report.bundleIntegrity.integrityOk;
collectSecurityReport();
// @ts-expect-error unknown option
collectSecurityReport({ pingURL: '/ping' });

// Visitor detection
expectType<void>()(startVisitorMonitoring());
expectType<void>()(stopVisitorMonitoring());
const visitor = await detectVisitor();
expectType<VisitorVerdict>()(visitor.verdict);
expectType<number>()(visitor.scores.aiAgent);
expectType<'low' | 'medium' | 'high'>()(visitor.coverage);
// @ts-expect-error there is no such verdict
if (visitor.verdict === 'human') getNonce();
expectType<VisitorVerdict | undefined>()(report.visitor?.verdict);

// Page monitoring
const honeypot = createHoneypot(document.createElement('form'), { name: 'fax' });
expectType<boolean>()(honeypot.isTriggered());
startScriptMonitoring({
  allowed: ['/app.js', { src: 'https://cdn.test/*' }, { hash: 'sha256-abc' }],
  onChange: ({ type, script }) => {
    expectType<'added' | 'changed'>()(type);
    expectType<boolean | null>()(script.authorized);
  },
});
// @ts-expect-error a script needs a src or a hash
startScriptMonitoring({ allowed: [{ integrity: 'sha256-abc' }] });
expectType<void>()(stopScriptMonitoring());
expectType<ScriptRecord[]>()(await getScriptInventory());
const headers = await checkSecurityHeaders('/', { 'x-frame-options': 'DENY', csp: /self/, hsts: true });
expectType<string[]>()(headers.missing);
expectType<() => void>()(listenForPolicyReports(({ blockedURL }) => expectType<string>()(blockedURL)));

// Request signing
const signer = await createRequestSigner();
expectType<string>()(signer.keyThumbprint);
expectType<string>()(await signer.sign({ method: 'POST', url: '/api', body: '{}' }));
// @ts-expect-error objects must be serialized first, so both sides hash the same bytes
signer.sign({ method: 'POST', url: '/api', body: { a: 1 } });
