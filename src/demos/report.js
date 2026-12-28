import { collectSecurityReport } from 'client-trace';
import { BACKEND_URL, isOnline, request, withSession } from '../api.js';
import { VERDICTS } from '../live.js';

const getServerConfig = () =>
  withSession(async ({ hashedIp, secret }) => {
    const { sha256 } = await request('/api/integrity/hash');
    return {
      bundleUrl: `${BACKEND_URL}/api/integrity/bundle`,
      expectedBundleHash: sha256,
      pingUrl: `${BACKEND_URL}/api/network/proxy`,
      userUniqueId: 'user-123',
      hashedIp,
      secret,
    };
  });

const yesNo = (value) => (value ? 'Yes' : 'No');

const report = {
  id: 'full-report',
  title: 'Everything at once',
  text: 'Runs every check and returns one object that you can send to your server. Without the backend, only the browser checks run.',
  code: `
const report = await collectSecurityReport({
  bundleUrl: '/app.js',
  expectedBundleHash,
  pingUrl: '/api/ping',
});`,
  actions: [
    {
      label: 'Create the report',
      run: async () => {
        const raw = await collectSecurityReport(isOnline() ? await getServerConfig() : {});
        const unknownScripts = raw.scriptInventory?.filter((script) => !script.authorized).length ?? 0;
        const rows = [
          ['Visitor', raw.visitor ? VERDICTS[raw.visitor.verdict] : 'Not recorded. Press Start at the top'],
          ['Older bot check', raw.botSignals.botLikely ? 'Bot likely' : 'No bot signs'],
          ['Unknown scripts', unknownScripts],
          ['Network functions replaced', yesNo(raw.networkTampering.tampered)],
          ['Storage changed', yesNo(raw.storageTampering.storageTampered)],
        ];
        if (raw.bundleIntegrity) rows.push(['File unchanged', yesNo(raw.bundleIntegrity.integrityOk)]);
        if (raw.proxyDetection) rows.push(['Proxy headers', yesNo(raw.proxyDetection.proxyLikely)]);
        if (raw.timingAnomalies) rows.push(['Slow connection', yesNo(raw.timingAnomalies.anomaly)]);
        return { tone: 'info', title: `${Object.keys(raw).length} checks finished`, rows, raw };
      },
    },
  ],
};

export const reportDemos = [report];
