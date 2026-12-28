// Tests the built page against the real backend in every installed Chromium browser.
// Usage: npm run test:browser   (Node.js 22+, needs the backend branch, by default in ../backend)
// Settings: BACKEND_DIR, SCREENSHOT_DIR
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { build, preview } from 'vite';

const root = path.dirname(import.meta.dirname);
const backendDir = path.resolve(root, process.env.BACKEND_DIR || '../backend');
const screenshotDir = process.env.SCREENSHOT_DIR;
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'client-trace-demo-'));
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

function getFreePort() {
  return new Promise((resolve) => {
    const server = net.createServer().listen(0, 'localhost', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

async function buildPage(name, backendUrl) {
  process.env.VITE_BACKEND_URL = backendUrl;
  const outDir = path.join(tempDir, name);
  await build({ root, logLevel: 'error', build: { outDir, emptyOutDir: true } });
  return outDir;
}

async function servePage(outDir, port) {
  const server = await preview({
    root,
    logLevel: 'error',
    build: { outDir },
    preview: { port, strictPort: true },
  });
  return { url: `http://localhost:${port}/`, close: () => server.close() };
}

async function startBackend(port, allowedOrigin) {
  const child = spawn(process.execPath, ['server.js'], {
    cwd: backendDir,
    env: { ...process.env, NODE_ENV: '', PUBLIC_URL: '', PORT: port, ALLOWED_ORIGINS: allowedOrigin },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  process.once('exit', () => child.kill()); // Also after a failure
  for (let i = 0; i < 100; i++) {
    if (await fetch(`http://localhost:${port}/api/health`).catch(() => null)) return child;
    await sleep(100);
  }
  throw new Error('The backend did not start');
}

/** Starts a browser. `openTab` connects to a new window through the DevTools protocol. */
async function launch(executable, profile) {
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
      // Hides automation flags, so only behavior is left to judge
      '--disable-blink-features=AutomationControlled',
      '--remote-debugging-port=0',
      `--user-data-dir=${profile}`,
      'about:blank',
    ],
    { stdio: 'ignore' },
  );
  const exited = new Promise((resolve) => child.once('exit', resolve));
  const portFile = path.join(profile, 'DevToolsActivePort');
  for (let i = 0; i < 200 && !(fs.existsSync(portFile) && fs.readFileSync(portFile, 'utf8')); i++)
    await sleep(100);
  const port = fs.readFileSync(portFile, 'utf8').split('\n')[0];
  const { webSocketDebuggerUrl } = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
  const browser = await connect(webSocketDebuggerUrl);
  const openTab = async () => {
    const { targetId } = await browser.send('Target.createTarget', { url: 'about:blank', newWindow: true });
    const tab = await connect(`ws://127.0.0.1:${port}/devtools/page/${targetId}`);
    await Promise.all(
      ['Page', 'Runtime', 'Log', 'Accessibility'].map((domain) => tab.send(`${domain}.enable`)),
    );
    // Two windows are used at once, and both must behave as if they had focus
    await tab.send('Emulation.setFocusEmulationEnabled', { enabled: true });
    return tab;
  };
  const close = async () => {
    await Promise.race([browser.send('Browser.close').catch(() => {}), sleep(2000)]);
    await Promise.race([exited, sleep(3000)]);
    if (child.exitCode === null) child.kill();
  };
  return { openTab, close };
}

async function connect(address) {
  const socket = new WebSocket(address);
  await new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = reject;
  });

  let id = 0;
  const waiting = new Map();
  const problems = [];
  socket.onmessage = ({ data }) => {
    const { id: replyId, method, params, error, result } = JSON.parse(data);
    if (replyId) {
      const { resolve, reject } = waiting.get(replyId);
      waiting.delete(replyId);
      if (error) reject(new Error(error.message));
      else resolve(result);
    } else if (method === 'Runtime.exceptionThrown') {
      problems.push(params.exceptionDetails.exception?.description || params.exceptionDetails.text);
    } else if (method === 'Log.entryAdded' && ['error', 'warning'].includes(params.entry.level)) {
      problems.push(`${params.entry.text} ${params.entry.url || ''}`);
    } else if (method === 'Runtime.consoleAPICalled' && ['error', 'warning'].includes(params.type)) {
      problems.push(params.args.map((arg) => arg.value ?? arg.description).join(' '));
    }
  };
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      waiting.set(++id, { resolve, reject });
      socket.send(JSON.stringify({ id, method, params }));
    });
  const evaluate = async (expression) => {
    const { result, exceptionDetails } = await send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description || exceptionDetails.text);
    return result.value;
  };
  const waitFor = async (expression, label = expression) => {
    for (let i = 0; i < 150; i++) {
      if (await evaluate(expression).catch(() => false)) return;
      await sleep(100);
    }
    throw new Error(`Timed out waiting for: ${label}`);
  };
  return { send, evaluate, waitFor, problems };
}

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
const press = async (tab, key, code = {}) => {
  await tab.send('Input.dispatchKeyEvent', { type: 'keyDown', key, ...code });
  await tab.send('Input.dispatchKeyEvent', { type: 'keyUp', key, ...code });
};
const find = (scope, label) =>
  `[...document.querySelectorAll('${scope} button')].find(b => b.textContent === ${JSON.stringify(label)})`;
const centerOf = (tab, expression) =>
  tab.evaluate(`(() => {
    const node = ${expression};
    node.scrollIntoView({ block: 'center', behavior: 'instant' });
    const { x, y, width, height } = node.getBoundingClientRect();
    return [x + width / 2, y + height / 2];
  })()`);
const clickOn = async (tab, expression) => {
  const [x, y] = await centerOf(tab, expression);
  await mouse(tab, 'mouseMoved', x, y);
  await click(tab, x, y);
};

const openGroupOf = async (tab, id) => {
  const group = `document.querySelector('#${id}').closest('.group')`;
  if (await tab.evaluate(`${group}.hidden`))
    await clickOn(tab, `document.getElementById('tab-' + ${group}.id)`);
  assert.equal(await tab.evaluate(`${group}.hidden`), false, `tab of ${id} did not open`);
};

/** Clicks a demo button and returns what the result area shows. */
async function runDemo(tab, id, label) {
  const output = `document.querySelector('#${id} .result')`;
  await openGroupOf(tab, id);
  const before = await tab.evaluate(`${output}.dataset.runs || '0'`);
  await clickOn(tab, find(`#${id}`, label));
  await tab.waitFor(`${output}.dataset.runs > ${before}`, `${id}: ${label}`);
  return tab.evaluate(`({
    tone: ${output}.querySelector('.tone').className.split('tone-')[1],
    title: ${output}.querySelector('.result-title').textContent,
    simulated: ${output}.querySelector('.tag') !== null,
    text: ${output}.innerText,
    raw: JSON.parse(${output}.querySelector('pre')?.textContent || 'null'),
  })`);
}

// [demo, button, expected tone, expected title, simulated]
const DEMOS = [
  ['server-opinion', 'Ask the server', 'info', /continue/],
  ['honeypot', 'Submit the form', 'ok', /empty/],
  ['honeypot', 'Fill it in like a bot', 'found', /filled in/, true],
  ['honeypot', 'Submit the form', 'ok', /empty/],
  ['fingerprint', 'Create a fingerprint', 'info', /hash/],
  ['scripts', 'List the scripts', 'ok', /Every script/],
  ['scripts', 'Add an unknown script', 'found', /1 of 2/, true],
  ['headers', 'Check this page', 'found', /need attention/],
  ['policies', 'Load a foreign image', 'found', /Blocked/, true],
  ['policies', 'Insert text as HTML', 'found', /Blocked/, true],
  ['storage', 'Check a stored value', 'ok', /unchanged/],
  ['storage', 'Change it first', 'found', /was changed/, true],
  ['storage', 'Check a stored value', 'ok', /unchanged/],
  ['requests', 'Send a signed request', 'ok', /accepted/],
  ['requests', 'Change the body', 'found', /body was changed/, true],
  ['requests', 'Send it twice', 'found', /already used/, true],
  ['payloads', 'Send signed data', 'ok', /accepted/],
  ['payloads', 'Change the data', 'found', /signature does not match/, true],
  ['tokens', 'Create and check a token', 'ok', /accepted/],
  ['tokens', 'Use another network', 'found', /network address/, true],
  ['encryption', 'Encrypt and send', 'ok', /decrypted/],
  ['encryption', 'Damage it on the way', 'found', /was changed/, true],
  ['functions', 'Check the functions', 'ok', /original/],
  ['functions', 'Replace fetch first', 'found', /replaced/, true],
  ['functions', 'Check the functions', 'ok', /original/],
  ['bundle', 'Check the good file', 'ok', /unchanged/],
  ['bundle', 'Check a changed file', 'found', /was changed/, true],
  ['proxy', 'Look for a proxy', 'ok', /No proxy/],
  ['proxy', 'Pretend there is one', 'found', /through a proxy/, true],
  ['timing', 'Measure a request', /ok|found/, /speed|Slower/],
  ['full-report', 'Create the report', 'info', /checks finished/],
];

const VERDICT = `document.querySelector('.verdict').textContent`;
const LIVE_REASONS = `[...document.querySelectorAll('.reasons li')].map(li => li.textContent)`;
const marks = (tab) =>
  tab.evaluate(`[...document.querySelectorAll('.mark, #practice-text')].map(m => {
    const { x, y, width, height } = m.getBoundingClientRect();
    return [x + width / 2, y + height / 2];
  })`);

async function testLivePanel(tab, check, shoot) {
  const start = () => clickOn(tab, `document.querySelector('#live-buttons button')`);
  await check('live panel: nothing recorded before Start', async () => {
    for (const [x, y] of await marks(tab)) await click(tab, x, y);
    assert.equal(await tab.evaluate(VERDICT), 'Press Start to find out');
  });
  await check('live panel: no input -> not sure', async () => {
    await start();
    await sleep(700);
    assert.equal(await tab.evaluate(VERDICT), 'Not sure yet');
  });
  await check('live panel: agent-like input matches the example', async () => {
    await start();
    for (const [x, y] of await marks(tab)) {
      await mouse(tab, 'mouseMoved', x, y);
      await click(tab, x, y);
    }
    await tab.send('Input.insertText', { text: 'hello there' });
    await tab.waitFor(`${VERDICT} === 'Looks like an AI agent'`);
    const read = `document.querySelector('.readout').innerText.replace(/^.*\\n/, '')`;
    const measured = await tab.evaluate(read);
    await clickOn(tab, find('#live-buttons', 'Show an AI agent example'));
    assert.equal(
      await tab.evaluate(`document.querySelector('.readout .tag').textContent`),
      'Example, not you',
    );
    assert.equal(await tab.evaluate(read), measured);
    await shoot('agent-example');
  });
  await check('live panel: natural input -> human', async () => {
    await start();
    let [fromX, fromY] = [20, 20];
    for (const [x, y] of await marks(tab)) {
      for (let step = 1; step <= 18; step++) {
        const t = step / 18;
        const bend = Math.sin(t * Math.PI) * 25;
        await mouse(tab, 'mouseMoved', fromX + (x - fromX) * t, fromY + (y - fromY) * t ** 1.5 + bend);
        await sleep(12);
      }
      await click(tab, x, y);
      [fromX, fromY] = [x, y];
    }
    for (const [i, key] of [...'hello there'].entries()) {
      await sleep([70, 150, 100, 210][i % 4]);
      await press(tab, key, { text: key });
    }
    await tab.waitFor(`${VERDICT} === 'Looks human'`);
    assert.equal((await tab.evaluate(LIVE_REASONS)).length, 2);
    await shoot('human');
  });
}

// [group, one of its demos]
const GROUPS = [
  ['visitor', 'honeypot'],
  ['monitoring', 'scripts'],
  ['signing', 'requests'],
  ['integrity', 'bundle'],
  ['network', 'proxy'],
  ['report', 'full-report'],
];

async function testLayout(tab, check, shoot) {
  for (const [name, width, height, mobile] of [
    ['desktop', 1280, 900, false],
    ['tablet', 768, 1000, true],
    ['phone', 360, 740, true],
  ]) {
    await check(`layout: ${name} has no sideways scrolling and usable buttons`, async () => {
      await tab.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile });
      await sleep(200);
      for (const [group, sample] of GROUPS) {
        await openGroupOf(tab, sample);
        const { overflow, clipped } = await tab.evaluate(`({
        overflow: document.documentElement.scrollWidth - innerWidth,
        clipped: [...document.querySelectorAll('button:not([role=tab]), .result, h1, h2, h3')].filter(n => {
          const { left, right } = n.getBoundingClientRect();
          return left < 0 || right > innerWidth + 1;
        }).map(n => n.textContent.slice(0, 40)),
      })`);
        assert.ok(overflow <= 0, `${group} scrolls sideways by ${overflow}px`);
        assert.deepEqual(clipped, [], group);
      }
      for (const theme of ['light', 'dark']) {
        await openGroupOf(tab, theme === 'light' ? 'scripts' : 'requests');
        await tab.evaluate(`scrollTo({ top: 0, behavior: 'instant' })`);
        await tab.send('Emulation.setEmulatedMedia', {
          features: [{ name: 'prefers-color-scheme', value: theme }],
        });
        await shoot(`${name}-${theme}`, true);
      }
    });
  }
  await tab.send('Emulation.setDeviceMetricsOverride', {
    width: 1280,
    height: 900,
    deviceScaleFactor: 1,
    mobile: false,
  });
}

async function testAccessibility(tab, check) {
  await check('every control has a name, every id is unique', async () => {
    const { nodes } = await tab.send('Accessibility.getFullAXTree');
    const unnamed = nodes.filter(
      (n) => !n.ignored && ['button', 'link', 'textbox'].includes(n.role?.value) && !n.name?.value,
    );
    assert.equal(unnamed.length, 0);
    assert.deepEqual(
      await tab.evaluate(
        `[...document.querySelectorAll('[id]')].map(n => n.id).filter((id, i, all) => all.indexOf(id) !== i)`,
      ),
      [],
    );
  });
  await check('text contrast is at least 4.5:1 in light and dark', async () => {
    for (const theme of ['light', 'dark']) {
      await tab.send('Emulation.setEmulatedMedia', {
        features: [{ name: 'prefers-color-scheme', value: theme }],
      });
      const low = await tab.evaluate(`(() => {
        const css = getComputedStyle(document.documentElement);
        const light = (name) => {
          const hex = css.getPropertyValue(name).trim().replace(/^#(.)(.)(.)$/, '#$1$1$2$2$3$3');
          const [r, g, b] = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255)
            .map(v => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
          return 0.2126 * r + 0.7152 * g + 0.0722 * b;
        };
        const pairs = ['--text', '--muted', '--accent', '--ok', '--found', '--error']
          .flatMap(c => [[c, '--bg'], [c, '--surface']]).concat([
            ['--on-accent', '--accent'], ['--on-hero', '--hero'], ['--hero-muted', '--hero'], ['--on-hero', '--hero-deep'],
            ['--hero-muted', '--hero-deep'], ['--sun', '--hero'], ['--sun', '--hero-deep'], ['--on-sun', '--sun'],
            ...['--text', '--muted', '--accent', '--ok', '--found', '--error'].map(c => [c, '--inset']),
          ]);
        return pairs.map(([a, b]) => {
          const [x, y] = [light(a), light(b)];
          return [a, b, (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05)];
        }).filter(([, , ratio]) => !(ratio >= 4.5));
      })()`);
      assert.deepEqual(low, [], theme);
    }
  });
  await check('tabs work with the arrow keys and the address', async () => {
    await openGroupOf(tab, 'honeypot');
    await tab.evaluate(`document.getElementById('tab-visitor').focus()`);
    await press(tab, 'ArrowRight', { code: 'ArrowRight', windowsVirtualKeyCode: 39 });
    assert.deepEqual(
      await tab.evaluate(
        `[document.activeElement.id, location.hash, document.querySelectorAll('.group:not([hidden])').length]`,
      ),
      ['tab-monitoring', '#monitoring', 1],
    );
    await tab.evaluate(`location.hash = 'network'`);
    await tab.waitFor(`!document.getElementById('network').hidden`);
  });
  await check('works with the keyboard alone', async () => {
    await openGroupOf(tab, 'storage');
    await tab.evaluate(`document.querySelector('.skip-link').focus()`);
    const tabKey = { code: 'Tab', windowsVirtualKeyCode: 9 };
    const target = find('#storage', 'Change it first');
    let reached = false;
    for (let i = 0; i < 80 && !reached; i++) {
      await press(tab, 'Tab', tabKey);
      const hasOutline = await tab.evaluate(
        `getComputedStyle(document.activeElement).outlineStyle !== 'none'`,
      );
      assert.ok(
        hasOutline,
        `focus is not visible on ${await tab.evaluate(`document.activeElement.outerHTML.slice(0, 80)`)}`,
      );
      assert.notEqual(await tab.evaluate(`document.activeElement.name`), 'company_website');
      reached = await tab.evaluate(`document.activeElement === ${target}`);
    }
    assert.ok(reached, 'button not reachable with Tab');
    const before = await tab.evaluate(`Number(document.querySelector('#storage .result').dataset.runs || 0)`);
    await press(tab, 'Enter', { code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' });
    await tab.waitFor(`document.querySelector('#storage .result').dataset.runs > ${before}`);
    assert.ok(await tab.evaluate(`document.activeElement === ${target}`), 'focus was lost');
  });
}

const EXPECTED_PROBLEMS = [/tracker\.example/, /TrustedHTML/];

async function openPage(tab, url) {
  await tab.send('Page.navigate', { url });
  await tab.waitFor(
    `location.href === ${JSON.stringify(url)} && document.querySelectorAll('.demo').length > 0`,
  );
}

/** Returns a function that saves a screenshot when SCREENSHOT_DIR is set. */
const createCamera =
  (tab, name) =>
  async (label, isFullPage = false) => {
    if (!screenshotDir) return;
    const { data } = await tab.send('Page.captureScreenshot', {
      captureBeyondViewport: isFullPage,
      ...(isFullPage
        ? {
            clip: {
              x: 0,
              y: 0,
              scale: 1,
              ...(await tab.evaluate(
                `({ width: innerWidth, height: document.documentElement.scrollHeight })`,
              )),
            },
          }
        : {}),
    });
    fs.mkdirSync(screenshotDir, { recursive: true });
    fs.writeFileSync(path.join(screenshotDir, `${name}-${label}.png`), data, 'base64');
  };

/** Opens the page in a tab that looks like a normal browser, the way stealth tools do it. */
async function openAsVisitor(tab, url) {
  const { userAgent } = await tab.send('Browser.getVersion');
  await tab.send('Emulation.setUserAgentOverride', {
    userAgent: userAgent.replace('Headless', ''),
    acceptLanguage: 'en-US',
    userAgentMetadata: {
      brands: [{ brand: 'Chromium', version: '150' }],
      platform: { win32: 'Windows', darwin: 'macOS', linux: 'Linux' }[process.platform],
      platformVersion: '',
      architecture: '',
      model: '',
      mobile: false,
    },
  });
  await tab.send('Emulation.setDeviceMetricsOverride', {
    width: 1280,
    height: 900,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await openPage(tab, url);
}

const checkConsole = (tab, check, part) =>
  check(`${part}: no unexpected console messages or policy violations`, () => {
    assert.deepEqual(
      tab.problems.filter((text) => !EXPECTED_PROBLEMS.some((p) => p.test(text))),
      [],
    );
  });

async function testDemos(tab, name, url, check) {
  const shoot = createCamera(tab, name);
  await openAsVisitor(tab, url);
  await check('backend shown as online', () =>
    tab.waitFor(`document.querySelector('#backend-status').dataset.status === 'online'`),
  );
  await clickOn(tab, find('#live-buttons', 'Start'));
  for (const [id, label, tone, title, simulated = false] of DEMOS) {
    await check(`${id}: ${label}`, async () => {
      const result = await runDemo(tab, id, label);
      const detail = JSON.stringify(result);
      assert.doesNotMatch(result.text, /\[object|undefined|NaN/, detail);
      if (tone instanceof RegExp) assert.match(result.tone, tone, detail);
      else assert.equal(result.tone, tone, detail);
      assert.match(result.title, title, detail);
      assert.equal(result.simulated, simulated, detail);
      if (id === 'policies') assert.match(result.text, /Sent to the server\s+Yes/, detail);
      if (id === 'full-report') {
        for (const key of ['bundleIntegrity', 'sessionIntegrity', 'visitor', 'scriptInventory'])
          assert.ok(result.raw[key], key);
      }
    });
  }
  await testLayout(tab, check, shoot);
  await testAccessibility(tab, check);
  await checkConsole(tab, check, 'demos');
}

async function testLive(tab, name, url, check) {
  await openAsVisitor(tab, url);
  await testLivePanel(tab, check, createCamera(tab, name));
  await checkConsole(tab, check, 'live panel');
}

async function testWithoutBackend(tab, url, status, check) {
  await openPage(tab, url);
  await check(`backend ${status}: page says so`, () =>
    tab.waitFor(`document.querySelector('#backend-status').dataset.status === '${status}'`),
  );
  await check(`backend ${status}: server demos explain, browser demos work`, async () => {
    const failed = await runDemo(tab, 'requests', 'Send a signed request');
    assert.equal(failed.tone, 'error');
    assert.match(failed.title, /backend/);
    assert.equal((await runDemo(tab, 'storage', 'Check a stored value')).tone, 'ok');
    assert.equal((await runDemo(tab, 'full-report', 'Create the report')).tone, 'info');
  });
}

if (!fs.existsSync(path.join(backendDir, 'node_modules'))) {
  console.error(`Backend not found or not installed: ${backendDir}. Set BACKEND_DIR to the backend branch.`);
  process.exit(1);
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
}, 150_000);

const [pagePort, plainPort, backendPort] = [await getFreePort(), await getFreePort(), await getFreePort()];
async function buildAndServe() {
  // One after the other, because Vite allows one build per project at a time
  const outDir = await buildPage('page', `http://localhost:${backendPort}`);
  const plainOutDir = await buildPage('plain', '');
  return Promise.all([servePage(outDir, pagePort), servePage(plainOutDir, plainPort)]);
}
const [[page, plainPage], backend] = await Promise.all([
  buildAndServe(),
  startBackend(backendPort, `http://localhost:${pagePort}`),
]);

const runs = await Promise.all(
  installed.map(async ([name, executable]) => {
    const results = [];
    const check = async (title, run) => {
      const started = performance.now();
      try {
        await run();
        results.push({ title, ok: true, ms: Math.round(performance.now() - started) });
      } catch (error) {
        results.push({ title, ok: false, detail: error.message });
      }
    };
    const browser = await launch(executable, path.join(tempDir, name));
    const [tab, liveTab] = [await browser.openTab(), await browser.openTab()];
    await Promise.all([
      check('demos: finished', () => testDemos(tab, name, page.url, check)),
      check('live panel: finished', () => testLive(liveTab, name, page.url, check)),
    ]);
    return { name, results, browser, tab, liveTab, check };
  }),
);
backend.kill();
await Promise.all(
  runs.map(async ({ browser, tab, liveTab, check }) => {
    await Promise.all([
      check('backend offline: finished', () => testWithoutBackend(tab, page.url, 'offline', check)),
      check('backend not-set: finished', () => testWithoutBackend(liveTab, plainPage.url, 'not-set', check)),
    ]);
    await browser.close();
  }),
);
await Promise.all([page.close(), plainPage.close()]);
clearTimeout(timer);

for (const { name, results } of runs) {
  const failed = results.filter((result) => !result.ok);
  console.log(`\n${name}: ${results.length - failed.length}/${results.length} passed`);
  if (process.argv.includes('--verbose'))
    results.forEach(({ title, ms }) => console.log(`  ${ms ?? 'FAIL'} ms  ${title}`));
  failed.forEach(({ title, detail }) => console.log(`  FAIL ${title}\n       ${detail}`));
  if (failed.length) process.exitCode = 1;
}
try {
  fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
} catch {
  console.warn(`Could not remove ${tempDir}`);
}
