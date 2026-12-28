import { detectProxy, detectTimingAnomalies } from 'client-trace';
import { backendAddress } from '../api.js';

async function checkProxy(path) {
  const raw = await detectProxy(await backendAddress(path));
  if (raw.error) throw new Error(raw.error);
  const { via, 'x-forwarded-for': forwarded } = raw.detectedHeaders;
  return {
    tone: raw.proxyLikely ? 'found' : 'ok',
    title: raw.proxyLikely ? 'The response passed through a proxy' : 'No proxy headers found',
    text: raw.proxyLikely
      ? undefined
      : 'Most proxies and VPNs do not announce themselves, so this does not rule one out.',
    rows: [
      ['Via', via || 'Not present'],
      ['X-Forwarded-For', forwarded || 'Not present'],
    ],
    raw,
  };
}

const proxy = {
  id: 'proxy',
  title: 'Proxy headers',
  text: 'Looks for headers that proxies add to a response.',
  needsBackend: true,
  code: `
const { proxyLikely, detectedHeaders } = await detectProxy('/api/ping');`,
  actions: [
    { label: 'Look for a proxy', run: () => checkProxy('/api/network/proxy') },
    {
      label: 'Pretend there is one',
      simulated: true,
      run: () => checkProxy('/api/network/proxy?simulate=true'),
    },
  ],
};

const formatMs = (value) => (value === undefined ? 'Not available' : `${Math.round(value)} ms`);

const timing = {
  id: 'timing',
  title: 'Slow connection steps',
  text: 'Measures each step of a request and points out unusually slow ones. Slow is often just slow: a sleeping server or weak Wi-Fi looks the same as someone in the middle.',
  needsBackend: true,
  code: `
const { anomaly, metrics } = await detectTimingAnomalies('/api/ping', {
  dns: 100,
  ttfb: 200,
});`,
  actions: [
    {
      label: 'Measure a request',
      run: async () => {
        const raw = await detectTimingAnomalies(await backendAddress('/api/network/timing'));
        if (raw.error) throw new Error(raw.error);
        const { dns, tcp, ttfb, totalDuration } = raw.metrics;
        return {
          tone: raw.anomaly ? 'found' : 'ok',
          title: raw.anomaly ? 'Slower than expected' : 'Normal speed',
          rows: [
            ['Name lookup', `${formatMs(dns)} (limit 100 ms)`],
            ['Connection', formatMs(tcp)],
            ['First byte', `${formatMs(ttfb)} (limit 200 ms)`],
            ['Total', formatMs(totalDuration)],
          ],
          raw,
        };
      },
    },
  ],
};

export const networkDemos = [proxy, timing];
