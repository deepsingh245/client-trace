import { decryptTelemetry, encryptTelemetry } from '../index.js';

const tamper = (base64) => {
  const bytes = Buffer.from(base64, 'base64');
  bytes[0] ^= 1;
  return bytes.toString('base64');
};

describe('telemetry encryption', () => {
  const payload = { event: 'login', nested: { list: [1, 'é'] } };

  test('decrypts what encryptTelemetry produced', async () => {
    const encrypted = await encryptTelemetry(payload, 'secret');
    expect(await decryptTelemetry(encrypted, 'secret')).toEqual(payload);
  });

  test.each(['authTag', 'ciphertext'])('rejects a modified %s', async (field) => {
    const encrypted = await encryptTelemetry(payload, 'secret');
    encrypted[field] = tamper(encrypted[field]);
    await expect(decryptTelemetry(encrypted, 'secret')).rejects.toThrow();
  });

  test('handles large payloads', async () => {
    const large = 'x'.repeat(1_000_000);
    const encrypted = await encryptTelemetry(large, 'secret');
    expect((await decryptTelemetry(encrypted, 'secret')) === large).toBe(true);
  });

  test('rejects the wrong secret', async () => {
    const encrypted = await encryptTelemetry(payload, 'secret');
    await expect(decryptTelemetry(encrypted, 'other')).rejects.toThrow();
  });
});
