import { jest } from '@jest/globals';
import { checkSecurityHeaders } from '../index.js';

describe('checkSecurityHeaders', () => {
  let fetchMock;

  beforeEach(() => {
    globalThis.document = { baseURI: 'https://app.test/shop/' };
    globalThis.window = { location: { origin: 'https://app.test' } };
    jest.spyOn(console, 'error').mockImplementation(() => {});
    const headers = { 'content-security-policy': "script-src 'self'", 'x-frame-options': 'DENY' };
    fetchMock = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => new Response('', { headers }));
  });

  afterEach(() => {
    jest.restoreAllMocks();
    delete globalThis.document;
    delete globalThis.window;
  });

  test('passes when every header matches', async () => {
    const result = await checkSecurityHeaders('checkout', {
      'Content-Security-Policy': /script-src 'self'/g,
      'X-Frame-Options': 'DENY',
    });
    expect(result).toEqual({ ok: true, missing: [], changed: [] });
    expect(fetchMock.mock.calls[0][0]).toBe('https://app.test/shop/checkout');
  });

  test('lists missing and changed headers', async () => {
    const expected = { 'x-frame-options': 'SAMEORIGIN', 'strict-transport-security': true };
    expect(await checkSecurityHeaders('/', expected)).toEqual({
      ok: false,
      missing: ['strict-transport-security'],
      changed: [{ name: 'x-frame-options', actual: 'DENY' }],
    });
  });

  test('refuses other origins and reports failed requests', async () => {
    expect((await checkSecurityHeaders('https://evil.test/', {})).error).toMatch('same-origin');
    expect(fetchMock).not.toHaveBeenCalled();
    fetchMock.mockResolvedValue(new Response('', { status: 500 }));
    expect(await checkSecurityHeaders('/', {})).toMatchObject({
      ok: false,
      error: 'Request failed with status 500',
    });
  });
});
