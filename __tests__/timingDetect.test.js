import { jest } from '@jest/globals';
import { detectTimingAnomalies } from '../index.js';

const ABSOLUTE_URL = 'https://app.test/api/ping';
const createEntry = (startTime, ttfb) => ({
  startTime,
  domainLookupStart: 0,
  domainLookupEnd: 5,
  connectStart: 5,
  connectEnd: 15,
  requestStart: 15,
  responseStart: 15 + ttfb,
});

describe('detectTimingAnomalies', () => {
  let entries;

  beforeEach(() => {
    entries = [];
    globalThis.document = { baseURI: 'https://app.test/page/' };
    jest
      .spyOn(performance, 'getEntriesByName')
      .mockImplementation((name) => (name === ABSOLUTE_URL ? [...entries] : []));
  });

  afterEach(() => {
    jest.restoreAllMocks();
    delete globalThis.document;
  });

  const mockFetch = (onFetch) =>
    jest.spyOn(globalThis, 'fetch').mockImplementation(async () => onFetch());

  test.each(['/api/ping', ABSOLUTE_URL])('finds the entry for %s', async (url) => {
    mockFetch(() => entries.push(createEntry(performance.now(), 500)));
    const result = await detectTimingAnomalies(url);
    expect(result.anomaly).toBe(true);
    expect(result.metrics).toMatchObject({ dns: 5, ttfb: 500, tcp: 10 });
  });

  test('waits for an entry recorded after fetch resolves, ignoring older ones', async () => {
    entries.push(createEntry(performance.now() - 1000, 500));
    mockFetch(() => {
      const entry = createEntry(performance.now(), 20);
      setTimeout(() => entries.push(entry), 30);
    });
    const result = await detectTimingAnomalies('/api/ping');
    expect(result.anomaly).toBe(false);
    expect(result.metrics.ttfb).toBe(20);
  });

  test('falls back to the total duration when no entry is recorded', async () => {
    mockFetch(() => {});
    const result = await detectTimingAnomalies('/api/ping');
    expect(result.anomaly).toBe(false);
    expect(Object.keys(result.metrics)).toEqual(['totalDuration']);
  });
});
