import { detectVisitor, startVisitorMonitoring, stopVisitorMonitoring } from 'client-trace';
import { el } from './ui.js';

const UPDATE_MS = 500;
const MAX_POINTS = 3000;

export const VERDICTS = {
  'human-like': 'Looks human',
  automation: 'Looks automated',
  'ai-agent-like': 'Looks like an AI agent',
  unknown: 'Not sure yet',
};

const REASONS = {
  'webdriver-flag': 'The browser says it is controlled by software',
  'headless-browser': 'The browser runs without a window',
  'automation-globals': 'An automation tool left traces in the page',
  'patched-webdriver': 'The automation flag was hidden or replaced',
  'platform-mismatch': 'The browser contradicts itself about the operating system',
  'notification-mismatch': 'The browser contradicts itself about notifications',
  'clicks-without-movement': 'The pointer jumped straight to each click',
  'instant-typing': 'Text appeared faster than anyone can type',
  'scripted-clicks': 'Some clicks came from code',
  'natural-movement': 'The pointer travelled between clicks',
  'natural-typing': 'Typing had an uneven, natural rhythm',
};

const COVERAGE = { low: 'very little', medium: 'some', high: 'plenty of' };

// Measured with this page in a scripted browser. test/browser.js checks that it is still accurate
const AGENT_EXAMPLE = {
  verdict: 'ai-agent-like',
  scores: { human: 0, automation: 0, aiAgent: 0.8 },
  reasons: ['clicks-without-movement', 'instant-typing'],
  coverage: 'high',
};

const MARKS = [
  { x: 0.14, y: 0.36 },
  { x: 0.84, y: 0.24 },
  { x: 0.52, y: 0.76 },
];

function createTrace(canvas) {
  const context = canvas.getContext('2d');
  let points = [];
  let isQueued = false;

  function draw() {
    isQueued = false;
    const { width, height } = canvas.getBoundingClientRect();
    const scale = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
    context.scale(scale, scale);
    const color = getComputedStyle(canvas).color;
    context.strokeStyle = color;
    context.fillStyle = color;
    context.lineWidth = 4;
    context.lineCap = 'round';
    context.lineJoin = 'round';
    context.beginPath();
    points.forEach(({ type, x, y }) => {
      if (type === 'move') context.lineTo(x * width, y * height);
      else if (type === 'start') context.moveTo(x * width, y * height);
    });
    context.stroke();
    points
      .filter(({ type }) => type === 'click')
      .forEach(({ x, y }) => {
        context.beginPath();
        context.arc(x * width, y * height, 11, 0, Math.PI * 2);
        context.fill();
      });
  }
  const queueDraw = () => {
    if (!isQueued) requestAnimationFrame(draw);
    isQueued = true;
  };
  new ResizeObserver(queueDraw).observe(canvas);
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', queueDraw);

  return {
    set(next) {
      points = next;
      queueDraw();
    },
    add(type, event) {
      const box = canvas.getBoundingClientRect();
      const point = {
        type,
        x: (event.clientX - box.left) / box.width,
        y: (event.clientY - box.top) / box.height,
      };
      points.push(point);
      if (points.length > MAX_POINTS) points.shift();
      queueDraw();
    },
  };
}

function createReadout(container) {
  const label = el('p', { class: 'result-label' });
  const verdict = el('p', { class: 'verdict', role: 'status' });
  const reasons = el('ul', { class: 'reasons' });
  const scores = [
    ['Human', 'human'],
    ['Automation', 'automation'],
    ['AI agent', 'aiAgent'],
  ].map(([name, key]) => {
    const bar = el('span', { class: 'bar-fill' });
    const value = el('span', { class: 'bar-value' });
    const row = el(
      'div',
      { class: 'bar-row' },
      el('span', {}, name),
      el('span', { class: 'bar' }, bar),
      value,
    );
    return { key, bar, value, row };
  });
  const note = el('p', { class: 'quiet' });
  container.append(
    el('div', { class: 'readout-main' }, label, verdict, reasons),
    el(
      'div',
      { class: 'readout-scores' },
      scores.map(({ row }) => row),
      note,
    ),
  );

  return function show({ state, title, result }) {
    label.replaceChildren(el('span', { class: 'tag' }, state));
    const text = title || VERDICTS[result.verdict];
    if (verdict.textContent !== text) verdict.textContent = text; // Announced only when it changes
    container.dataset.verdict = result?.verdict || 'none';
    reasons.replaceChildren(
      ...(result?.reasons || []).map((reason) => el('li', {}, REASONS[reason] || reason)),
    );
    scores.forEach(({ key, bar, value }) => {
      const score = result?.scores[key] || 0;
      bar.style.width = `${score * 100}%`;
      value.textContent = result ? score.toFixed(2) : '-';
    });
    note.textContent = result
      ? `Based on ${COVERAGE[result.coverage]} input. Scores follow fixed rules and are not probabilities.`
      : 'Scores follow fixed rules and are not probabilities.';
  };
}

export function createLivePanel() {
  const hero = document.getElementById('hero');
  const canvas = el('canvas', { 'aria-hidden': 'true' });
  hero.append(canvas);
  const marks = MARKS.map(({ x, y }, i) => {
    const mark = el(
      'button',
      {
        type: 'button',
        class: 'mark',
        'aria-label': `Practice mark ${i + 1}`,
        onclick: () => mark.classList.add('done'),
      },
      String(i + 1),
    );
    mark.style.left = `${x * 100}%`;
    mark.style.top = `${y * 100}%`;
    return mark;
  });
  const field = el('input', {
    id: 'practice-text',
    type: 'text',
    autocomplete: 'off',
    spellcheck: 'false',
    placeholder: 'The quick brown fox',
  });
  const area = el('div', { class: 'practice-area' }, marks);
  document
    .getElementById('practice')
    .append(
      el('p', { class: 'practice-hint' }, 'Click the three marks, then type a few words.'),
      area,
      el('label', { for: 'practice-text' }, 'Type here'),
      field,
    );

  const trace = createTrace(canvas);
  const show = createReadout(document.getElementById('readout'));
  let timer = null;
  let run = 0;

  function clearPractice() {
    marks.forEach((mark) => mark.classList.remove('done'));
    field.value = '';
    trace.set([]);
  }

  async function update(currentRun) {
    const result = await detectVisitor();
    if (currentRun === run) show({ state: timer ? 'Recording' : 'Stopped', result });
  }

  function stop() {
    clearInterval(timer);
    timer = null;
    stopVisitorMonitoring();
    startButton.textContent = 'Start';
  }

  function start() {
    stop();
    clearPractice();
    startVisitorMonitoring();
    const currentRun = ++run;
    timer = setInterval(() => update(currentRun), UPDATE_MS);
    startButton.textContent = 'Start over';
    stopButton.hidden = false;
    update(currentRun);
  }

  const startButton = el('button', { type: 'button', class: 'primary', onclick: start }, 'Start');
  const stopButton = el(
    'button',
    {
      type: 'button',
      hidden: true,
      onclick: () => {
        stop();
        update(run);
        startButton.focus();
        stopButton.hidden = true;
      },
    },
    'Stop',
  );
  const exampleButton = el(
    'button',
    {
      type: 'button',
      onclick: () => {
        stop();
        run++;
        stopButton.hidden = true;
        clearPractice();
        marks.forEach((mark) => mark.classList.add('done'));
        marks.forEach((mark) => {
          const { left, top, width, height } = mark.getBoundingClientRect();
          trace.add('click', { clientX: left + width / 2, clientY: top + height / 2 });
        });
        show({ state: 'Example, not you', result: AGENT_EXAMPLE });
      },
    },
    'Show an AI agent example',
  );
  document.getElementById('live-buttons').append(startButton, stopButton, exampleButton);

  let isInside = false;
  hero.addEventListener('pointerleave', () => (isInside = false));
  hero.addEventListener('pointermove', (event) => {
    if (!timer) return;
    trace.add(isInside ? 'move' : 'start', event);
    isInside = true;
  });
  hero.addEventListener('pointerdown', (event) => timer && trace.add('click', event));

  show({ state: 'Not recording', title: 'Press Start to find out' });
}
