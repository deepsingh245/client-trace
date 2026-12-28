import { jest } from '@jest/globals';
import { detectTimingAnomalies } from '../index.js';

describe('detectTimingAnomalies', () => {
  afterEach(() => {
    jest.restoreAllMocks();
    delete globalThis.document;
  });

  test.each(['/api/ping', 'https://app.test/api/ping'])('finds the entry for %s', async (url) => {
    const entry = {
      domainLookupStart: 0,
      domainLookupEnd: 5,
      connectStart: 5,
      connectEnd: 15,
      requestStart: 15,
      responseStart: 515,
    };
    globalThis.document = { baseURI: 'https://app.test/page/' };
    jest.spyOn(globalThis, 'fetch').mockResolvedValue({});
    jest
      .spyOn(performance, 'getEntriesByName')
      .mockImplementation((name) => (name === 'https://app.test/api/ping' ? [entry] : []));

    const result = await detectTimingAnomalies(url);
    expect(result.anomaly).toBe(true);
    expect(result.metrics).toMatchObject({ dns: 5, ttfb: 500, tcp: 10 });
  });
});
