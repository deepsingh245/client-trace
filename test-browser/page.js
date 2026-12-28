// Checks that run inside the browser. Started by run.js, which also provides the endpoints used here.
import * as ct from '/pkg/index.js';
const results = [];
const check = async (name, fn) => {
  try { const d = await fn(); results.push({ name, ok: true, detail: d }); }
  catch (e) { results.push({ name, ok: false, detail: `${e.name}: ${e.message}` }); }
};
const ok = (c, m) => { if (!c) throw new Error(m); };
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const addScript = (src) => { const s = document.createElement('script'); if (src) s.src = src; else s.textContent = '1'; document.head.append(s); };
const post = async (u, b) => (await fetch(u, { method: 'POST', body: JSON.stringify(b) })).json();

await check('exports 31 functions', () => ok(Object.keys(ct).length === 31, Object.keys(ct).length));
await check('verifyBundleIntegrity', async () => {
  const { hash } = await (await fetch('/hash')).json();
  ok((await ct.verifyBundleIntegrity('/pkg/index.js', hash)).integrityOk, 'good hash rejected');
  let cb; const bad = await ct.verifyBundleIntegrity('/pkg/index.js', 'x', f => cb = f);
  ok(!bad.integrityOk && cb.actual === hash, 'bad hash accepted');
  const miss = await ct.verifyBundleIntegrity('/nope', hash); ok(miss.actualHash === null && miss.error !== undefined, JSON.stringify(miss));
});
await check('generateSessionToken (server verifies)', async () => {
  const t = await ct.generateSessionToken('u1', 'ip', 'secret');
  ok((await post('/verify-token', t)).ok, 'server rejected token');
});
await check('detectNetworkAPITampering', () => {
  const clean = ct.detectNetworkAPITampering(); ok(!clean.tampered, JSON.stringify(clean));
  const f = window.fetch; window.fetch = (...a) => f(...a);
  const r = ct.detectNetworkAPITampering(); window.fetch = f;
  ok(r.tamperedFunctions.join() === 'fetch', JSON.stringify(r));
});
await check('detectProxy', async () => {
  ok(!(await ct.detectProxy('/ping')).proxyLikely, 'false positive');
  ok((await ct.detectProxy('/via')).proxyLikely, 'missed via header');
});
for (const u of ['/ping?rel', location.origin + '/ping?abs']) await check(`detectTimingAnomalies ${u.startsWith('/') ? 'relative' : 'absolute'} URL`, async () => {
  const r = await ct.detectTimingAnomalies(u); ok(r.metrics?.ttfb !== undefined, 'no detailed metrics: ' + JSON.stringify(r)); ok(!r.anomaly, 'fast flagged ' + JSON.stringify(r)); return r.metrics;
});
await check('detectTimingAnomalies slow server', async () => {
  const r = await ct.detectTimingAnomalies('/slow'); ok(r.anomaly && r.metrics.ttfb > 200, JSON.stringify(r)); return r.metrics;
});
await check('detectTimingAnomalies slow then fast, same URL', async () => {
  const a = await ct.detectTimingAnomalies('/once'), b = await ct.detectTimingAnomalies('/once');
  ok(a.anomaly && !b.anomaly && b.metrics.ttfb < 200, JSON.stringify([a, b]));
});
await check('getDeviceFingerprint', async () => {
  const a = await ct.getDeviceFingerprint(), b = await ct.getDeviceFingerprint();
  ok(/^[0-9a-f]{64}$/.test(a.fingerprintHash) && a.fingerprintHash === b.fingerprintHash, 'unstable'); return a.components;
});
await check('start/stopBehaviorMonitoring, detectBot', () => {
  const move = (i) => window.dispatchEvent(new MouseEvent('mousemove', { clientX: i * 5, clientY: 10 }));
  ct.startBehaviorMonitoring(); for (let i = 0; i < 60; i++) move(i);
  for (let i = 0; i < 8; i++) window.dispatchEvent(new MouseEvent('click'));
  ct.stopBehaviorMonitoring(); move(1);
  const r = ct.detectBot(); ok(r.botLikely && r.signals.rapidClicks && r.signals.movementCount === 50 && r.signals.entropy < 0.5, JSON.stringify(r)); return r.signals;
});
await check('detectInjections / stopInjectionMonitoring', async () => {
  const seen = []; ct.detectInjections(['chrome']);
  addScript('/evil.js'); const r2 = ct.detectInjections(['chrome'], d => seen.push(d.src)); addScript(); await sleep(50);
  const want = JSON.stringify([location.origin + '/evil.js', 'inline']);
  ok(JSON.stringify(r2.injectedScripts) === want, 'got ' + JSON.stringify(r2)); ok(JSON.stringify(seen) === want, 'callbacks ' + seen);
  const rep = await ct.collectSecurityReport(); ok(rep.scriptInjection.injectedScripts.length === 2, 'report missed scripts');
  ct.stopInjectionMonitoring(); addScript('/late.js'); await sleep(50);
  ok(seen.length === 2 && ct.detectInjections().injectedScripts.length === 0, 'not stopped'); ct.stopInjectionMonitoring();
});
await check('listenForCSPViolations', async () => {
  const got = []; ct.listenForCSPViolations(v => got.push(v));
  new Image().src = 'http://blocked.invalid/x.png'; await sleep(300);
  ok(got[0]?.violatedDirective.startsWith('img-src'), JSON.stringify(got)); return got[0].blockedURI;
});
await check('monitorStorage / checkStorageIntegrity', async () => {
  localStorage.setItem('k', '1'); await ct.monitorStorage(['k']);
  ok(!(await ct.checkStorageIntegrity()).storageTampered, 'false positive'); localStorage.setItem('k', '2');
  ok((await ct.checkStorageIntegrity()).tamperedKeys.join() === 'k', 'missed');
});
await check('getCookieSnapshot / checkCookieChanges', () => {
  const s = ct.getCookieSnapshot(); ok(!ct.checkCookieChanges(s), 'false positive'); document.cookie = 'a=1'; ok(ct.checkCookieChanges(s), 'missed');
});
await check('getNonce', () => {
  const n = Array.from({ length: 50 }, () => ct.getNonce().nonce); ok(new Set(n).size === 50, 'repeats'); ok(localStorage.getItem('ct_nonce_data') === null, 'stored');
});
await check('signPayload (server verifies)', async () => {
  const signed = await ct.signPayload({ z: { b: 1, a: [{ d: 'é', c: null }] }, nonce: ct.getNonce().nonce }, 'secret');
  ok((await post('/verify-sig', signed)).ok, 'server rejected'); signed.payload.z.b = 2; ok(!(await post('/verify-sig', signed)).ok, 'server accepted modified');
});
await check('encryptTelemetry (server decrypts) / decryptTelemetry', async () => {
  const p = { e: 'login', t: 'é✓', big: 'x'.repeat(20000) }, enc = await ct.encryptTelemetry(p, 'secret');
  ok(JSON.stringify((await post('/decrypt', enc)).data) === JSON.stringify(p), 'server'); ok(JSON.stringify(await ct.decryptTelemetry(enc, 'secret')) === JSON.stringify(p), 'browser');
  let bad = false; try { await ct.decryptTelemetry(enc, 'wrong'); } catch { bad = true; } ok(bad, 'wrong secret accepted');
});
await check('encryptTelemetry large payload (1 MB)', async () => {
  const p = 'x'.repeat(1e6); ok(await ct.decryptTelemetry(await ct.encryptTelemetry(p, 's'), 's') === p, 'mismatch');
});
await check('collectSecurityReport full config', async () => {
  const { hash } = await (await fetch('/hash')).json();
  const r = await ct.collectSecurityReport({ bundleUrl: '/pkg/index.js', expectedBundleHash: hash, pingUrl: '/ping', userUniqueId: 'u', hashedIp: 'h', secret: 's' });
  ok(Object.keys(r).length === 10 && r.bundleIntegrity.integrityOk && r.nonceInfo.nonce, Object.keys(r).join()); return { globals: r.scriptInjection.suspiciousGlobals };
});
await fetch('/done', { method: 'POST', body: JSON.stringify({ ua: navigator.userAgent, results }) });
