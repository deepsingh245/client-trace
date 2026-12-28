/**
 * Visitor Classification
 * Estimates whether input looks human, scripted or driven by an AI agent.
 * Only counts and timings are kept: never key values, typed text or a history of positions.
 */

const MAX_KEY_GAPS = 50;
const KEY_PAUSE_MS = 2000; // Longer gaps are thinking time, not typing rhythm
const JUMP_DISTANCE_PX = 50;
const MAX_JUMP_MOVES = 2; // Automation usually sends one move event, straight to the target
const MIN_NATURAL_MOVES = 5;
const MIN_BLOCK_INSERT = 8;
const MODIFIER_KEYS = new Set(['Shift', 'Control', 'Alt', 'AltGraph', 'Meta', 'CapsLock']);
const AUTOMATION_GLOBALS = [
    '__playwright__binding__', '__pwInitScripts', '__playwright_builtins__',
    '__selenium_unwrapped', '__webdriver_evaluate', '__webdriver_script_fn',
    '__nightmare', '_phantom', 'callPhantom', 'domAutomation'
];

const createState = () => ({
    lastPress: null,
    movesSincePress: 0,
    jumpClicks: 0,
    naturalClicks: 0,
    comparedClicks: 0,
    scriptedClicks: 0,
    blockInserts: 0,
    lastKeyTime: null,
    keyGaps: [],
    touchUsed: false
});

let state = createState();
let active = false;
let started = false;

function handlePointerMove(e) {
    if (!e.isTrusted || e.pointerType !== 'mouse') return;
    // A busy page merges moves into one event, which must not look like a jump
    const merged = typeof e.getCoalescedEvents === 'function' ? e.getCoalescedEvents().length : 0;
    state.movesSincePress += Math.max(1, merged);
}

function handlePointerDown(e) {
    if (!e.isTrusted) return;
    if (e.pointerType !== 'mouse') {
        state.touchUsed = true;
        state.lastPress = null; // The mouse position is no longer comparable
        state.movesSincePress = 0;
        return;
    }

    if (state.lastPress) {
        const distance = Math.hypot(e.clientX - state.lastPress.x, e.clientY - state.lastPress.y);
        if (distance > JUMP_DISTANCE_PX) {
            state.comparedClicks++;
            if (state.movesSincePress <= MAX_JUMP_MOVES) state.jumpClicks++;
            else if (state.movesSincePress >= MIN_NATURAL_MOVES) state.naturalClicks++;
        }
    }
    state.lastPress = { x: e.clientX, y: e.clientY };
    state.movesSincePress = 0;
}

function handleClick(e) {
    if (!e.isTrusted) state.scriptedClicks++;
}

function handleKeyDown(e) {
    if (!e.isTrusted || e.repeat || e.isComposing || MODIFIER_KEYS.has(e.key)) return;
    if (state.lastKeyTime !== null) {
        const gap = e.timeStamp - state.lastKeyTime;
        if (gap <= KEY_PAUSE_MS) {
            if (state.keyGaps.length >= MAX_KEY_GAPS) state.keyGaps.shift();
            state.keyGaps.push(gap);
        }
    }
    state.lastKeyTime = e.timeStamp;
}

function handleInput(e) {
    // Paste, autofill, IME and spelling replacements all use other input types
    if (!e.isTrusted || e.isComposing || e.inputType !== 'insertText' || !e.data) return;
    if ([...e.data].length < MIN_BLOCK_INSERT) return;
    const sinceKey = state.lastKeyTime === null ? Infinity : e.timeStamp - state.lastKeyTime;
    if (sinceKey > 1000) state.blockInserts++;
}

const listeners = {
    pointermove: handlePointerMove,
    pointerdown: handlePointerDown,
    click: handleClick,
    keydown: handleKeyDown,
    input: handleInput
};
const listenerOptions = { capture: true, passive: true };

/**
 * Starts recording input counts and timings, discarding any earlier recording.
 */
export function startVisitorMonitoring() {
    if (active) return;
    state = createState();
    Object.entries(listeners).forEach(([type, fn]) => window.addEventListener(type, fn, listenerOptions));
    active = true;
    started = true;
}

/**
 * Stops recording. What was recorded so far is kept for detectVisitor().
 */
export function stopVisitorMonitoring() {
    Object.entries(listeners).forEach(([type, fn]) => window.removeEventListener(type, fn, listenerOptions));
    active = false;
}

/** Internal: lets collectSecurityReport() include a verdict only when recording was started. */
export function wasVisitorMonitoringStarted() {
    return started;
}

function median(values) {
    const sorted = [...values].sort((a, b) => a - b);
    const middle = Math.floor(sorted.length / 2);
    return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
}

function variation(values) {
    const mean = values.reduce((sum, v) => sum + v, 0) / values.length;
    if (mean === 0) return 0;
    return Math.sqrt(values.reduce((sum, v) => sum + (v - mean) ** 2, 0) / values.length) / mean;
}

function findAutomationArtifacts() {
    const found = [];
    const brands = navigator.userAgentData?.brands || [];
    if (navigator.webdriver === true) found.push('webdriver-flag');
    if (/HeadlessChrome/.test(navigator.userAgent) || brands.some(b => /HeadlessChrome/.test(b.brand))) {
        found.push('headless-browser');
    }
    if (AUTOMATION_GLOBALS.some(name => name in window)) found.push('automation-globals');
    return found;
}

function isWebdriverPatched() {
    if (Object.getOwnPropertyDescriptor(navigator, 'webdriver')) return true;
    const getter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(navigator), 'webdriver')?.get;
    return Boolean(getter) && !Function.prototype.toString.call(getter).includes('[native code]');
}

function isPlatformMismatched() {
    const pattern = {
        Windows: /Windows/,
        macOS: /Macintosh/,
        Android: /Android/,
        Linux: /Linux|X11/,
        'Chrome OS': /CrOS/
    }[navigator.userAgentData?.platform];
    return Boolean(pattern) && !pattern.test(navigator.userAgent);
}

async function isNotificationMismatched() {
    // Frames and insecure pages can legitimately report different values
    if (!window.isSecureContext || window.top !== window) return false;
    if (typeof Notification === 'undefined' || !navigator.permissions?.query) return false;
    try {
        const { state: queried } = await navigator.permissions.query({ name: 'notifications' });
        return Notification.permission === 'denied' && queried === 'prompt';
    } catch {
        return false;
    }
}

async function findContradictions() {
    const found = [];
    if (isWebdriverPatched()) found.push('patched-webdriver');
    if (isPlatformMismatched()) found.push('platform-mismatch');
    if (await isNotificationMismatched()) found.push('notification-mismatch');
    return found;
}

function getCoverage() {
    const { comparedClicks, keyGaps, blockInserts } = state;
    const hasClicks = comparedClicks >= 2;
    const hasTyping = keyGaps.length >= 5 || blockInserts > 0;
    if (hasClicks && hasTyping) return 'high';
    return hasClicks || hasTyping ? 'medium' : 'low';
}

const round = (value) => Math.round(Math.min(1, Math.max(0, value)) * 100) / 100;

/**
 * Estimates what kind of visitor produced the recorded input.
 * The scores are rule-based, not probabilities. Never use the verdict alone to block someone.
 * @returns {Promise<{ verdict: string, scores: { human: number, automation: number, aiAgent: number }, reasons: string[], coverage: string }>}
 */
export async function detectVisitor() {
    const { keyGaps, jumpClicks, naturalClicks, comparedClicks, blockInserts, scriptedClicks } = state;
    const artifacts = findAutomationArtifacts();
    const contradictions = await findContradictions();
    const coverage = getCoverage();

    const agentSignals = [];
    if (jumpClicks >= 2 && jumpClicks / comparedClicks >= 0.5) agentSignals.push('clicks-without-movement');
    const typedInstantly = keyGaps.length >= 5 && median(keyGaps) < 10;
    // Phone keyboards and dictation can insert whole words at once
    const insertedInstantly = blockInserts > 0 && !state.touchUsed;
    if (typedInstantly || insertedInstantly) agentSignals.push('instant-typing');

    const humanSignals = [];
    if (naturalClicks >= 2 && jumpClicks === 0) humanSignals.push('natural-movement');
    if (keyGaps.length >= 5 && median(keyGaps) >= 30 && variation(keyGaps) > 0.2) {
        humanSignals.push('natural-typing');
    }

    // Weak: the page's own code may also call element.click()
    const weakSignals = scriptedClicks >= 2 ? ['scripted-clicks'] : [];
    const weakScore = weakSignals.length * 0.1;
    const isAutomation = artifacts.length > 0 || contradictions.length >= 2;
    const hasNegative = isAutomation || contradictions.length > 0 || agentSignals.length > 0;

    let verdict = 'unknown';
    if (isAutomation) verdict = 'automation';
    else if (agentSignals.length >= 2) verdict = 'ai-agent-like';
    else if (!hasNegative && humanSignals.length > 0 && coverage !== 'low') verdict = 'human-like';

    return {
        verdict,
        scores: {
            human: round([0, 0.6, 0.8][humanSignals.length] * (hasNegative ? 0.3 : 1)),
            automation: round(isAutomation ? 0.95 : contradictions.length * 0.4 + weakScore),
            aiAgent: round([0, 0.4, 0.8][agentSignals.length] + weakScore)
        },
        reasons: [...artifacts, ...contradictions, ...agentSignals, ...weakSignals, ...humanSignals],
        coverage
    };
}
