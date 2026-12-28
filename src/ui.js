/** Creates an element. Text is always inserted as text, never as HTML. */
export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (value === undefined || value === false) continue;
    if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
    else if (name === 'class') node.className = value;
    else node.setAttribute(name, value === true ? '' : value);
  }
  node.append(...children.flat(Infinity).filter((child) => child !== null && child !== undefined));
  return node;
}

export const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export const facts = (rows) =>
  el(
    'dl',
    { class: 'facts' },
    rows.map(([name, value]) => [el('dt', {}, name), el('dd', {}, String(value))]),
  );

const LABELS = {
  ok: 'Passed',
  found: 'Problem found',
  info: 'Result',
  error: 'Could not run',
};

function renderResult({ tone, title, text, rows, raw, simulated }) {
  return [
    el(
      'p',
      { class: 'result-label' },
      el('span', { class: `tone tone-${tone}` }, LABELS[tone]),
      simulated ? el('span', { class: 'tag' }, 'Simulated') : null,
    ),
    el('p', { class: 'result-title' }, title),
    text ? el('p', {}, text) : null,
    rows?.length ? facts(rows) : null,
    raw === undefined
      ? null
      : el(
          'details',
          {},
          el('summary', {}, 'Raw result'),
          el('pre', { tabindex: '0' }, JSON.stringify(raw, null, 2)),
        ),
  ].filter(Boolean);
}

/**
 * Builds one demo.
 * @param {{ id: string, title: string, text: string, code: string, needsBackend?: boolean,
 *   actions: { label: string, run: () => object | Promise<object>, simulated?: boolean }[],
 *   controls?: (runFirst: () => void) => Node }} spec
 *   An action returns `{ tone, title, text?, rows?, raw? }`. The first action is the main one.
 */
export function createDemo({ id, title, text, code, needsBackend, actions, controls }) {
  const output = el(
    'div',
    { class: 'result', role: 'status' },
    el('p', { class: 'quiet' }, 'No result yet.'),
  );
  let isRunning = false;

  async function run(action) {
    if (isRunning) return;
    isRunning = true;
    // Not `disabled`, which would take keyboard focus away
    buttons.forEach((button) => button.setAttribute('aria-disabled', 'true'));
    output.setAttribute('aria-busy', 'true');
    let result;
    try {
      result = await action.run();
    } catch (error) {
      result = { tone: 'error', title: error.message };
    }
    const isSimulated = action.simulated && result.tone !== 'error';
    output.replaceChildren(...renderResult({ ...result, simulated: isSimulated }));
    output.removeAttribute('aria-busy');
    output.dataset.runs = Number(output.dataset.runs || 0) + 1;
    buttons.forEach((button) => button.removeAttribute('aria-disabled'));
    isRunning = false;
  }

  const buttons = actions.map((action, i) =>
    el(
      'button',
      { type: 'button', class: i === 0 ? 'primary' : false, onclick: () => run(action) },
      action.label,
    ),
  );

  return el(
    'article',
    { class: 'demo', id, 'aria-labelledby': `${id}-title` },
    el(
      'div',
      { class: 'demo-about' },
      el('h3', { id: `${id}-title` }, title),
      el('p', {}, text),
      needsBackend ? el('p', { class: 'quiet needs-backend' }, 'Uses the demo backend.') : null,
      controls ? controls(() => run(actions[0])) : null,
      el('div', { class: 'buttons' }, buttons),
      el('details', {}, el('summary', {}, 'Code'), el('pre', { tabindex: '0' }, code.trim())),
    ),
    output,
  );
}
