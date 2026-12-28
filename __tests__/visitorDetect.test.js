import { detectVisitor, startVisitorMonitoring, stopVisitorMonitoring } from '../index.js';

const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
let handlers;
let time;

const setNavigator = (values) =>
  Object.defineProperty(globalThis, 'navigator', {
    value: { userAgent: 'Mozilla/5.0 (Windows NT 10.0) Chrome/150', ...values },
    configurable: true,
  });
const fire = (type, event) => handlers[type]({ isTrusted: true, timeStamp: time, ...event });
const move = (times, event) => {
  for (let i = 0; i < times; i++) fire('pointermove', { pointerType: 'mouse', ...event });
};
const press = (x, pointerType = 'mouse') =>
  fire('pointerdown', { pointerType, clientX: x, clientY: 0 });
const type = (gaps, event) =>
  [0, ...gaps].forEach((gap) => {
    time += gap;
    fire('keydown', { key: 'a', ...event });
  });
const jumpClicks = () => [0, 200, 400].forEach((x) => (move(1), press(x)));
const naturalClicks = () => [0, 200, 400].forEach((x) => (move(20), press(x)));
const NATURAL_GAPS = [90, 140, 60, 180, 110, 75];

describe('detectVisitor', () => {
  beforeEach(() => {
    handlers = {};
    time = 5000;
    globalThis.window = {
      addEventListener: (name, fn) => (handlers[name] = fn),
      removeEventListener: (name) => delete handlers[name],
    };
    setNavigator();
    startVisitorMonitoring();
  });

  afterEach(() => {
    stopVisitorMonitoring();
    delete globalThis.window;
    if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
  });

  test('no input is unknown, not human', async () => {
    expect(await detectVisitor()).toEqual({
      verdict: 'unknown',
      scores: { human: 0, automation: 0, aiAgent: 0 },
      reasons: [],
      coverage: 'low',
    });
  });

  test('natural movement and typing is human-like', async () => {
    naturalClicks();
    type(NATURAL_GAPS);
    expect(await detectVisitor()).toMatchObject({
      verdict: 'human-like',
      coverage: 'high',
      reasons: ['natural-movement', 'natural-typing'],
    });
  });

  test('jump clicks with instant keys is ai-agent-like', async () => {
    jumpClicks();
    type([1, 1, 1, 1, 1]);
    expect(await detectVisitor()).toMatchObject({
      verdict: 'ai-agent-like',
      reasons: ['clicks-without-movement', 'instant-typing'],
    });
  });

  test('jump clicks with text inserted in one block is ai-agent-like', async () => {
    jumpClicks();
    fire('input', { inputType: 'insertText', data: 'hello world' });
    expect((await detectVisitor()).verdict).toBe('ai-agent-like');
  });

  test('a single agent signal stays unknown', async () => {
    jumpClicks();
    expect((await detectVisitor()).verdict).toBe('unknown');
    type(NATURAL_GAPS);
    expect((await detectVisitor()).verdict).toBe('unknown');
  });

  test('moves merged by a busy page are not a jump', async () => {
    [0, 200, 400].forEach((x) => {
      move(1, { getCoalescedEvents: () => Array(12) });
      press(x);
    });
    expect((await detectVisitor()).verdict).toBe('human-like');
  });

  test('repeated clicks in one place are not a jump', async () => {
    [0, 5, 0, 5, 0].forEach((x) => press(x));
    expect((await detectVisitor()).reasons).toEqual([]);
  });

  test('touch and keyboard-only visitors are not flagged', async () => {
    [0, 300, 600, 900].forEach((x) => press(x, 'touch'));
    fire('input', { inputType: 'insertText', data: 'predicted words' });
    expect(await detectVisitor()).toMatchObject({ verdict: 'unknown', reasons: [] });

    type(NATURAL_GAPS);
    expect((await detectVisitor()).verdict).toBe('human-like');
  });

  test('paste, autofill, IME, held keys and shortcuts are not instant typing', async () => {
    fire('input', { inputType: 'insertFromPaste', data: 'a long pasted text' });
    fire('input', { inputType: 'insertReplacementText', data: 'autofilled value' });
    fire('input', { inputType: 'insertText', data: 'composed text', isComposing: true });
    type([1, 1, 1, 1, 1, 1], { isComposing: true });
    type([1, 1, 1, 1, 1, 1], { repeat: true });
    type([1, 1, 1, 1, 1, 1], { key: 'Shift' });
    expect((await detectVisitor()).reasons).toEqual([]);
  });

  test('automation artifacts win over natural input', async () => {
    naturalClicks();
    setNavigator({ userAgent: 'HeadlessChrome/150' });
    expect(await detectVisitor()).toMatchObject({
      verdict: 'automation',
      reasons: ['headless-browser', 'natural-movement'],
    });
    setNavigator();
    window.__pwInitScripts = {};
    expect((await detectVisitor()).verdict).toBe('automation');
  });

  test('one contradiction blocks human-like, two mean automation', async () => {
    naturalClicks();
    setNavigator({ userAgentData: { platform: 'Linux' } });
    expect(await detectVisitor()).toMatchObject({ verdict: 'unknown' });
    setNavigator({ userAgentData: { platform: 'Linux' }, webdriver: false });
    expect(await detectVisitor()).toMatchObject({
      verdict: 'automation',
      reasons: ['patched-webdriver', 'platform-mismatch', 'natural-movement'],
    });
  });

  test('scripted clicks alone do not change the verdict', async () => {
    naturalClicks();
    fire('click', { isTrusted: false });
    fire('click', { isTrusted: false });
    expect(await detectVisitor()).toMatchObject({ verdict: 'human-like' });
    expect((await detectVisitor()).reasons).toContain('scripted-clicks');
  });

  test('stopping keeps the recording and starting again clears it', async () => {
    naturalClicks();
    stopVisitorMonitoring();
    expect(handlers).toEqual({});
    expect((await detectVisitor()).verdict).toBe('human-like');
    startVisitorMonitoring();
    expect((await detectVisitor()).verdict).toBe('unknown');
  });
});
