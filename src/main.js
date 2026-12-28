import { checkBackend, watchStatus } from './api.js';
import { createLivePanel } from './live.js';
import { createTabs } from './tabs.js';
import { el } from './ui.js';
import { integrityDemos } from './demos/integrity.js';
import { monitoringDemos, startPageMonitoring } from './demos/monitoring.js';
import { networkDemos } from './demos/network.js';
import { reportDemos } from './demos/report.js';
import { signingDemos } from './demos/signing.js';
import { visitorDemos } from './demos/visitor.js';

const GROUPS = [
  { id: 'visitor', title: 'Visitor', text: 'Who is on the page?', demos: visitorDemos },
  {
    id: 'monitoring',
    title: 'Page monitoring',
    text: 'Did something change your page?',
    demos: monitoringDemos,
  },
  { id: 'signing', title: 'Signing', text: 'Can the server trust what it receives?', demos: signingDemos },
  {
    id: 'integrity',
    title: 'Integrity',
    text: 'Is the code still the code you shipped?',
    demos: integrityDemos,
  },
  { id: 'network', title: 'Network', text: 'What happens between browser and server?', demos: networkDemos },
  { id: 'report', title: 'Full report', text: 'All checks in one call.', demos: reportDemos },
];

const STATUS_TEXT = {
  checking: 'Checking the backend',
  online: 'Backend online',
  offline: 'Backend offline. Browser-only demos still work.',
  'not-set': 'No backend set. Browser-only demos still work.',
};

startPageMonitoring();
createLivePanel();
createTabs(document.getElementById('tabs'), GROUPS);

const statusLine = document.getElementById('backend-status');
const retry = el('button', { type: 'button', class: 'link-button', onclick: checkBackend }, 'Try again');
watchStatus((status) => {
  if (statusLine.dataset.status === status) return;
  statusLine.dataset.status = status;
  statusLine.replaceChildren(STATUS_TEXT[status]);
  if (status === 'offline') statusLine.append(' ', retry);
});
checkBackend();
