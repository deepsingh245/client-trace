// Tests the packed library in every installed Chromium browser. No dependencies.
// Usage: npm run test:browser   (Node.js 22+)
import assert from 'node:assert/strict';
import { execFileSync, execSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const TIMEOUT_MS = 45000;
const testDir = import.meta.dirname;
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'client-trace-'));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const { ProgramFiles: pf, 'ProgramFiles(x86)': pf86, LOCALAPPDATA: local } = process.env;
const candidates = {
  Chrome: [
    ...[pf, pf86, local].map((dir) => dir && `${dir}/Google/Chrome/Application/chrome.exe`),
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
  ],
  Edge: [
    ...[pf86, pf].map((dir) => dir && `${dir}/Microsoft/Edge/Application/msedge.exe`),
    '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
    '/usr/bin/microsoft-edge',
  ],
};

function packLibrary() {
  const file = execSync(`npm pack --silent --pack-destination "${tempDir}"`).toString().trim();
  execFileSync('tar', ['-xzf', path.basename(file)], { cwd: tempDir });
  return path.join(tempDir, 'package');
}

const packageDir = packLibrary();
const { verifyRequestProof } = await import(pathToFileURL(path.join(packageDir, 'server.js')));

const hmac = (text) => crypto.createHmac('sha256', 'secret').update(text).digest('hex');
const base64 = (text) => Buffer.from(text, 'base64');
const sortKeys = (v) => {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (!v || typeof v !== 'object') return v;
  return Object.fromEntries(Object.keys(v).sort().map((key) => [key, sortKeys(v[key])]));
};

// Written independently of the library, following the README
const jsonRoutes = {
  '/hash': () => ({
    hash: crypto
      .createHash('sha256')
      .update(fs.readFileSync(path.join(packageDir, 'index.js')))
      .digest('hex'),
  }),
  '/verify-token': (body) => {
    const [version, content, signature] = JSON.parse(body).sessionToken.split('.');
    return { ok: version === 'v1' && hmac(base64(content)) === signature };
  },
  '/verify-sig': (body) => {
    const { payload, timestamp, signature } = JSON.parse(body);
    return { ok: hmac(JSON.stringify(sortKeys(payload)) + timestamp) === signature };
  },
  '/decrypt': (body) => {
    const { iv, ciphertext, authTag, salt } = JSON.parse(body);
    const key = crypto.pbkdf2Sync('secret', base64(salt), 100000, 32, 'sha256');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, base64(iv));
    decipher.setAuthTag(base64(authTag));
    const data = Buffer.concat([decipher.update(base64(ciphertext)), decipher.final()]);
    return { data: JSON.parse(data) };
  },
};

const pages = {
  '/': {
    headers: { 'content-security-policy': "img-src 'self'", 'x-frame-options': 'DENY' },
    body: '<script type="module" src="/page.js"></script>',
  },
  '/visitor': {
    body: '<input id="field" style="position:fixed;left:500px;top:300px;width:200px;height:40px">',
  },
  '/policies': {
    headers: {
      'content-security-policy-report-only': "img-src 'self'; require-trusted-types-for 'script'",
      'integrity-policy-report-only': 'blocked-destinations=(script)',
    },
    body: '<div id="target"></div><script>window.ready = true</script>',
  },
};

async function startServer() {
  let onceCalls = 0;
  let finishChecks;
  const checks = new Promise((resolve) => (finishChecks = resolve));
  const seen = new Set();

  const server = http.createServer(async (request, response) => {
    let body = '';
    for await (const chunk of request) body += chunk;
    const { pathname } = new URL(request.url, 'http://localhost');
    const send = (type, content) => response.setHeader('content-type', type).end(content);

    if (pages[pathname]) {
      Object.entries(pages[pathname].headers || {}).forEach(([k, v]) => response.setHeader(k, v));
      return send('text/html', `<!doctype html><link rel="icon" href="data:,">${pages[pathname].body}`);
    }
    if (jsonRoutes[pathname]) return send('application/json', JSON.stringify(jsonRoutes[pathname](body)));
    if (pathname === '/signed') {
      const result = await verifyRequestProof({
        proof: request.headers['x-proof'],
        method: request.method,
        url: `http://${request.headers.host}${request.url}`,
        body,
        expectedThumbprint: request.headers['x-thumbprint'],
        consumeNonce: (nonce) => !seen.has(nonce) && Boolean(seen.add(nonce)),
      });
      return send('application/json', JSON.stringify(result));
    }
    if (pathname === '/page.js') {
      return send('text/javascript', fs.readFileSync(path.join(testDir, 'page.js')));
    }
    if (/^\/pkg\/[\w/]+\.js$/.test(pathname)) {
      return send('text/javascript', fs.readFileSync(path.join(packageDir, pathname.slice(5))));
    }
    if (/^\/(evil|late|added|other)\.js$/.test(pathname)) return send('text/javascript', '');
    if (pathname === '/ping') return response.end();
    if (pathname === '/via') return response.setHeader('via', '1.1 proxy').end();
    if (pathname === '/slow') return setTimeout(() => response.end(), 400);
    if (pathname === '/once') return setTimeout(() => response.end(), onceCalls++ ? 0 : 400);
    if (pathname === '/done') {
      response.end();
      return finishChecks(JSON.parse(body).results);
    }
    response.statusCode = 404;
    return response.end();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { server, checks, origin: `http://127.0.0.1:${server.address().port}` };
}

/** Starts a browser and connects to its first tab through the DevTools protocol. */
async function launch(executable, profile, flags = []) {
  const child = spawn(
    executable,
    [
      '--headless=new',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-extensions',
      '--disable-background-networking',
      '--disable-component-update',
      '--disable-sync',
      '--remote-debugging-port=0',
      '--window-size=1000,800',
      `--user-data-dir=${profile}`,
      ...flags,
      'about:blank',
    ],
    { stdio: 'ignore' }
  );
  const exited = new Promise((resolve) => child.once('exit', resolve));
  const portFile = path.join(profile, 'DevToolsActivePort');
  for (let i = 0; i < 100 && !(fs.existsSync(portFile) && fs.readFileSync(portFile, 'utf8')); i++) {
    await sleep(100);
  }
  const port = fs.readFileSync(portFile, 'utf8').split('\n')[0];
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const socket = new WebSocket(targets.find((t) => t.type === 'page').webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = reject;
  });

  let id = 0;
  const waiting = new Map();
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    waiting.get(message.id)?.(message);
    waiting.delete(message.id);
  };
  const send = async (method, params = {}) => {
    const reply = await new Promise((resolve) => {
      waiting.set(++id, resolve);
      socket.send(JSON.stringify({ id, method, params }));
    });
    if (reply.error) throw new Error(`${method}: ${reply.error.message}`);
    return reply.result;
  };
  const evaluate = async (expression) => {
    const options = { awaitPromise: true, returnByValue: true };
    const { result, exceptionDetails } = await send('Runtime.evaluate', { expression, ...options });
    if (exceptionDetails) {
      throw new Error(exceptionDetails.exception?.description || exceptionDetails.text);
    }
    return result.value;
  };
  const open = async (url) => {
    await send('Page.navigate', { url });
    for (let i = 0; i < 100; i++) {
      const isReady = `location.href === ${JSON.stringify(url)} && document.readyState === 'complete'`;
      if (await evaluate(isReady).catch(() => false)) return;
      await sleep(50);
    }
    throw new Error(`Page did not load: ${url}`);
  };
  const close = async () => {
    await Promise.race([send('Browser.close').catch(() => {}), sleep(2000)]);
    await Promise.race([exited, sleep(3000)]);
    if (child.exitCode === null) child.kill();
  };
  return { send, evaluate, open, close };
}

const START = `import('/pkg/index.js').then(m => { window.ct = m; m.startVisitorMonitoring(); })`;
const DETECT = 'ct.detectVisitor()';
const POINTS = [[100, 100], [700, 500], [200, 600], [600, 320]]; // The last one is the text field

const mouse = (tab, type, x, y) =>
  tab.send('Input.dispatchMouseEvent', {
    type,
    x,
    y,
    ...(type === 'mouseMoved' ? {} : { button: 'left', clickCount: 1 }),
  });
const click = async (tab, x, y) => {
  await mouse(tab, 'mousePressed', x, y);
  await mouse(tab, 'mouseReleased', x, y);
};
const pressKey = async (tab, key) => {
  await tab.send('Input.dispatchKeyEvent', { type: 'keyDown', key, text: key });
  await tab.send('Input.dispatchKeyEvent', { type: 'keyUp', key });
};
const jumpAround = async (tab) => {
  for (const [x, y] of POINTS) {
    await mouse(tab, 'mouseMoved', x, y);
    await click(tab, x, y);
  }
};
const moveNaturally = async (tab) => {
  let [fromX, fromY] = [20, 20];
  for (const [x, y] of POINTS) {
    for (let step = 1; step <= 15; step++) {
      const t = step / 15;
      await mouse(tab, 'mouseMoved', fromX + (x - fromX) * t, fromY + (y - fromY) * t ** 1.5);
      await sleep(12);
    }
    await click(tab, x, y);
    [fromX, fromY] = [x, y];
  }
};

async function testVisitors(tab, origin, check) {
  const { userAgent } = await tab.send('Browser.getVersion');
  const platform = { win32: 'Windows', darwin: 'macOS', linux: 'Linux' }[process.platform];
  // Looks like a normal browser, the way stealth tools do it
  await tab.send('Emulation.setUserAgentOverride', {
    userAgent: userAgent.replace('Headless', ''),
    userAgentMetadata: {
      brands: [{ brand: 'Chromium', version: '150' }],
      platform,
      platformVersion: '',
      architecture: '',
      model: '',
      mobile: false,
    },
  });
  const scenario = (name, verdict, act) =>
    check(`detectVisitor: ${name} -> ${verdict}`, async () => {
      await tab.open(`${origin}/visitor`);
      await tab.evaluate(START);
      await act();
      const result = await tab.evaluate(DETECT);
      assert.equal(result.verdict, verdict, JSON.stringify(result));
      return result;
    });

  await scenario('no input', 'unknown', async () => {});
  await scenario('natural mouse and typing', 'human-like', async () => {
    await moveNaturally(tab);
    for (const [i, key] of [...'hello there'].entries()) {
      await sleep([70, 150, 100, 210][i % 4]);
      await pressKey(tab, key);
    }
  });
  await scenario('jump clicks and inserted text', 'ai-agent-like', async () => {
    await jumpAround(tab);
    await tab.send('Input.insertText', { text: 'hello there' });
  });
  await scenario('jump clicks only', 'unknown', () => jumpAround(tab));
  await scenario('touch only', 'unknown', async () => {
    for (const [x, y] of POINTS) {
      await tab.send('Input.dispatchTouchEvent', { type: 'touchStart', touchPoints: [{ x, y }] });
      await tab.send('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] });
    }
  });
}

async function testSigning(tab, origin, check) {
  const signedFetch = `(async () => {
    const signer = await (await import('/pkg/index.js')).createRequestSigner();
    const body = JSON.stringify({ item: 'é' });
    const proof = await signer.sign({ method: 'POST', url: '/signed?a=1#x', body });
    const send = (content) => fetch('/signed?a=1', { method: 'POST', body: content,
      headers: { 'x-proof': proof, 'x-thumbprint': signer.keyThumbprint } }).then(r => r.json());
    return { changed: await send('{}'), first: await send(body), again: await send(body),
      persisted: signer.persisted, thumbprint: signer.keyThumbprint };
  })()`;
  await check('createRequestSigner: verified by server.js, key survives reload', async () => {
    await tab.open(`${origin}/visitor`);
    const result = await tab.evaluate(signedFetch);
    assert.equal(result.changed.reason, 'body-mismatch');
    assert.equal(result.first.valid, true, JSON.stringify(result));
    assert.equal(result.again.reason, 'replayed');
    assert.equal(result.persisted, true);
    await tab.open(`${origin}/policies`);
    await tab.open(`${origin}/visitor`);
    assert.equal((await tab.evaluate(signedFetch)).thumbprint, result.thumbprint);
  });
  await check('createRequestSigner: private key cannot be exported', async () => {
    const outcome = await tab.evaluate(`new Promise((resolve, reject) => {
      const open = indexedDB.open('client-trace');
      open.onerror = reject;
      open.onsuccess = () => {
        const get = open.result.transaction('keys').objectStore('keys').get('request-signer');
        get.onsuccess = () => {
          open.result.close();
          crypto.subtle.exportKey('jwk', get.result.privateKey)
            .then(() => resolve('exported'), (e) => resolve(e.name));
        };
      };
    })`);
    assert.equal(outcome, 'InvalidAccessError');
  });
  await check('createRequestSigner: parallel calls share one key', async () => {
    const count = await tab.evaluate(`(async () => {
      indexedDB.deleteDatabase('client-trace');
      const { createRequestSigner } = await import('/pkg/index.js');
      const signers = await Promise.all(Array.from({ length: 5 }, createRequestSigner));
      return new Set(signers.map(s => s.keyThumbprint)).size;
    })()`);
    assert.equal(count, 1);
  });
}

async function testPolicies(tab, origin, check) {
  await check('listenForPolicyReports: CSP, Trusted Types and Integrity-Policy', async () => {
    await tab.open(`${origin}/policies`);
    const { reports, afterStop } = await tab.evaluate(`(async () => {
      const { listenForPolicyReports } = await import('/pkg/index.js');
      const wait = (ms) => new Promise(r => setTimeout(r, ms));
      const reports = [];
      const stop = listenForPolicyReports(r => reports.push(r));
      new Image().src = 'http://blocked.invalid/a.png';
      document.getElementById('target').innerHTML = '<b>x</b>';
      const script = document.createElement('script');
      script.src = '/added.js';
      document.head.append(script);
      await wait(600);
      stop();
      const count = reports.length;
      document.getElementById('target').innerHTML = '<i>y</i>';
      await wait(200);
      return { reports, afterStop: reports.length - count };
    })()`);
    const types = [...new Set(reports.map((r) => r.type))].sort();
    assert.deepEqual(types, ['csp', 'integrity-policy', 'trusted-types'], JSON.stringify(reports));
    assert.ok(reports.every((r) => r.reportOnly), 'reportOnly not set');
    assert.ok(reports.some((r) => r.type === 'integrity-policy' && r.blockedURL.endsWith('/added.js')));
    assert.equal(afterStop, 0);
  });
}

async function testPageMonitoring(tab, origin, check) {
  await check('script inventory: added, changed, inline, nested and removed scripts', async () => {
    await tab.open(`${origin}/policies`);
    const { list, changes } = await tab.evaluate(`(async () => {
      const ct = await import('/pkg/index.js');
      const wait = (ms) => new Promise(r => setTimeout(r, ms));
      const changes = [];
      const add = (props, parent = document.head) => {
        const s = Object.assign(document.createElement('script'), props);
        parent.append(s);
        return s;
      };
      const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('window.ready = true'));
      const hash = 'sha256-' + btoa(String.fromCharCode(...new Uint8Array(bytes)));
      ct.startScriptMonitoring({ allowed: ['/added.js', { hash }], onChange: c => changes.push(c) });
      add({ src: '/added.js' }).remove();
      const changed = add({ src: '/late.js' });
      await wait(50);
      changed.src = '/other.js';
      const box = document.createElement('div');
      add({ textContent: 'window.inlineRan = 1' }, box);
      document.body.append(box);
      add({ type: 'application/json', textContent: '{}' });
      await wait(50);
      return { list: await ct.getScriptInventory(), changes };
    })()`);
    const summary = list.map((s) => [s.src && new URL(s.src).pathname, s.authorized]);
    assert.deepEqual(summary, [
      [null, true],
      ['/added.js', true],
      ['/late.js', false],
      ['/other.js', false],
      [null, false],
    ]);
    assert.deepEqual(changes.map((c) => c.type), ['added', 'added', 'changed', 'added']);
  });
  await check('checkSecurityHeaders', async () => {
    const result = await tab.evaluate(`import('/pkg/index.js').then(m => m.checkSecurityHeaders('/', {
      'x-frame-options': 'SAMEORIGIN', 'content-security-policy': /img-src/, 'strict-transport-security': true }))`);
    assert.deepEqual(result.missing, ['strict-transport-security']);
    assert.deepEqual(result.changed, [{ name: 'x-frame-options', actual: 'DENY' }]);
  });
  await check('createHoneypot: invisible, not focusable, submitted with the form', async () => {
    const result = await tab.evaluate(`import('/pkg/index.js').then(({ createHoneypot }) => {
      const form = document.createElement('form');
      document.body.append(form);
      const trap = createHoneypot(form, { name: 'fax' });
      const input = form.elements.fax;
      const before = trap.isTriggered();
      input.value = 'bot';
      const right = input.getBoundingClientRect().right;
      const out = [before, trap.isTriggered(), new FormData(form).get('fax'), right < 0, input.tabIndex];
      trap.remove();
      return [...out, form.children.length];
    })`);
    assert.deepEqual(result, [false, true, 'bot', true, -1, 0]);
  });
  await check('collectSecurityReport includes started monitoring', async () => {
    const result = await tab.evaluate(`(async () => {
      const ct = await import('/pkg/index.js');
      ct.startVisitorMonitoring();
      const report = await ct.collectSecurityReport();
      return [typeof report.visitor.verdict, report.scriptInventory.length > 0];
    })()`);
    assert.deepEqual(result, ['string', true]);
  });
}

async function testBrowser(name, executable) {
  const results = [];
  const check = async (title, run) => {
    try {
      results.push({ name: title, ok: true, detail: await run() });
    } catch (error) {
      results.push({ name: title, ok: false, detail: error.message });
    }
  };
  const { server, checks, origin } = await startServer();
  const tabs = [];
  const start = async (label, flags) => {
    const tab = await launch(executable, path.join(tempDir, `${name}-${label}`), flags);
    tabs.push(tab);
    return tab;
  };
  // Default automation flags
  let plain;
  const runTimingSensitive = async () => {
    plain = await start('plain');
    await plain.open(`${origin}/`);
    results.push(...(await checks));
  };
  const runPlain = async () => {
    await check('detectVisitor: default automation flags -> automation', async () => {
      await plain.open(`${origin}/visitor`);
      await plain.evaluate(START);
      const result = await plain.evaluate(DETECT);
      assert.equal(result.verdict, 'automation', JSON.stringify(result));
      return result;
    });
    await testSigning(plain, origin, check);
    await testPolicies(plain, origin, check);
    await testPageMonitoring(plain, origin, check);
  };
  // Automation flags hidden, so only behavior is left to judge
  const runHidden = async () => {
    const hidden = await start('hidden', ['--disable-blink-features=AutomationControlled']);
    await testVisitors(hidden, origin, check);
  };
  // A second browser slows the machine down, so it starts after the network timing checks
  const outcomes = await Promise.allSettled([runTimingSensitive()]);
  if (plain) outcomes.push(...(await Promise.allSettled([runPlain(), runHidden()])));
  for (const outcome of outcomes) {
    if (outcome.status === 'rejected') {
      results.push({ name: 'test run', ok: false, detail: outcome.reason.stack });
    }
  }
  await Promise.all(tabs.map((tab) => tab.close()));
  server.closeAllConnections();
  server.close();
  return { name, results };
}

const installed = Object.entries(candidates)
  .map(([name, paths]) => [name, paths.find((p) => p && fs.existsSync(p))])
  .filter(([, executable]) => executable);
if (installed.length === 0) {
  console.error('No supported browser found');
  process.exit(1);
}

const timer = setTimeout(() => {
  console.error('Browser tests timed out');
  process.exit(1);
}, TIMEOUT_MS * 2);

let failed = false;
for (const { name, results } of await Promise.all(installed.map((b) => testBrowser(...b)))) {
  const passed = results.filter((r) => r.ok).length;
  failed ||= passed !== results.length;
  console.log(`\n${name}: ${passed}/${results.length} passed`);
  results.forEach((r) => {
    if (!r.ok) console.log(`  FAIL ${r.name}\n       ${r.detail}`);
    else if (process.argv.includes('--verbose')) {
      console.log(`  ok   ${r.name} ${r.detail === undefined ? '' : JSON.stringify(r.detail)}`);
    }
  });
}
clearTimeout(timer);
try {
  fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 8, retryDelay: 200 });
} catch {
  console.warn(`Could not remove ${tempDir}`);
}
process.exitCode = failed ? 1 : 0;
