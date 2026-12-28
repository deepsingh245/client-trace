import { createHoneypot, detectVisitor, getDeviceFingerprint } from 'client-trace';
import { request } from '../api.js';
import { VERDICTS } from '../live.js';
import { el } from '../ui.js';

const SIGNALS = {
  'missing-user-agent': 'No browser name was sent',
  'declared-agent': 'The visitor calls itself a crawler or AI agent',
  'script-client': 'The request comes from a script or a hidden browser',
  'missing-accept-language': 'No language was sent, which is unusual for a browser',
  'claims-agent-identity': 'The visitor claims a signed agent identity (not checked here)',
};

const serverOpinion = {
  id: 'server-opinion',
  title: 'Ask the server too',
  text: 'A browser result can be faked. The server adds what it sees in the request and suggests what to do next. It never says that someone is human.',
  needsBackend: true,
  code: `
const visitor = await detectVisitor();
await fetch('/api/visitor', {
  method: 'POST',
  body: JSON.stringify({ verdict: visitor.verdict }),
});`,
  actions: [
    {
      label: 'Ask the server',
      run: async () => {
        const { verdict } = await detectVisitor();
        const raw = await request('/api/visitor', { method: 'POST', body: JSON.stringify({ verdict }) });
        let tone = verdict === 'unknown' ? 'info' : 'ok';
        if (raw.suggestion !== 'allow') tone = 'found';
        return {
          tone,
          title: raw.suggestion === 'allow' ? 'Let the visitor continue' : 'Ask for an extra check',
          text: raw.note,
          rows: [
            ['Browser result', VERDICTS[verdict]],
            ['Server signals', raw.serverSignals.map((name) => SIGNALS[name] || name).join('. ') || 'None'],
          ],
          raw,
        };
      },
    },
  ],
};

let form;
let trap;

function checkTrap() {
  const isTriggered = trap.isTriggered();
  return {
    tone: isTriggered ? 'found' : 'ok',
    title: isTriggered ? 'The hidden field was filled in' : 'The hidden field is empty',
    text: isTriggered
      ? 'People do not see this field, so a simple bot probably filled the form. Browser autofill can also do this.'
      : 'Nothing suspicious. Smarter bots skip hidden fields, so combine this with other checks.',
    raw: { isTriggered },
  };
}

const honeypot = {
  id: 'honeypot',
  title: 'Trap for form bots',
  text: 'Adds a field that people cannot see. Simple bots fill in every field, including this one.',
  code: `
const trap = createHoneypot(form, { name: 'company_website' });

form.addEventListener('submit', () => {
  if (trap.isTriggered()) reviewLater();
});`,
  controls: (submit) => {
    form = el(
      'form',
      {
        class: 'field',
        onsubmit: (event) => {
          event.preventDefault();
          submit();
        },
      },
      el('label', { for: 'honeypot-name' }, 'Your name (not sent anywhere)'),
      el('input', { id: 'honeypot-name', name: 'name', type: 'text', autocomplete: 'off' }),
    );
    trap = createHoneypot(form, { name: 'company_website' });
    return form;
  },
  actions: [
    { label: 'Submit the form', run: checkTrap },
    {
      label: 'Fill it in like a bot',
      simulated: true,
      run: () => {
        [...form.elements].forEach((input) => (input.value = 'https://spam.example'));
        const result = checkTrap();
        form.reset();
        return result;
      },
    },
  ],
};

const fingerprint = {
  id: 'fingerprint',
  title: 'Device fingerprint',
  text: 'Combines device details into one hash, which helps to notice when a session moves to another device. Many devices share the same hash, and privacy law may require consent.',
  code: `
const { fingerprintHash, components } = await getDeviceFingerprint();`,
  actions: [
    {
      label: 'Create a fingerprint',
      run: async () => {
        const raw = await getDeviceFingerprint();
        const { components } = raw;
        return {
          tone: 'info',
          title: 'Your device hash',
          rows: [
            ['Hash', raw.fingerprintHash],
            ['Screen', components.screenResolution],
            ['Time zone', components.timezone],
            ['Language', components.language],
            ['Processor cores', components.hardwareConcurrency],
          ],
          raw,
        };
      },
    },
  ],
};

export const visitorDemos = [serverOpinion, honeypot, fingerprint];
