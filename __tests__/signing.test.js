import { createHmac } from 'node:crypto';
import { jest } from '@jest/globals';
import { signPayload } from '../index.js';

const NOW = 1700000000000;
const hmac = (text) => createHmac('sha256', 'secret').update(text + NOW).digest('hex');
const signatureOf = async (payload) => (await signPayload(payload, 'secret')).signature;

describe('signPayload', () => {
  beforeEach(() => jest.spyOn(Date, 'now').mockReturnValue(NOW));
  afterEach(() => jest.restoreAllMocks());

  test('ignores key order at every level', async () => {
    const a = await signatureOf({ x: { b: 1, a: [{ d: 1, c: 2 }] }, w: 0 });
    const b = await signatureOf({ w: 0, x: { a: [{ c: 2, d: 1 }], b: 1 } });
    expect(a).toBe(b);
    expect(a).toBe(hmac('{"w":0,"x":{"a":[{"c":2,"d":1}],"b":1}}'));
  });

  test('keeps array order significant', async () => {
    expect(await signatureOf([1, 2])).toBe(hmac('[1,2]'));
    expect(await signatureOf([2, 1])).not.toBe(await signatureOf([1, 2]));
  });

  test('serializes dates and strings as plain JSON', async () => {
    expect(await signatureOf({ at: new Date(0) })).toBe(hmac('{"at":"1970-01-01T00:00:00.000Z"}'));
    expect(await signatureOf('hi')).toBe(hmac('"hi"'));
  });
});
