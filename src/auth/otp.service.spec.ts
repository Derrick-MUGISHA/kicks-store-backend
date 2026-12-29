import type { DatabaseService } from '../database.service.js';
import { OtpService } from './otp.service.js';

describe('OtpService cryptography', () => {
  const originalSecret = process.env.OTP_HASH_SECRET;
  const otp = new OtpService({} as DatabaseService);

  beforeEach(() => {
    process.env.OTP_HASH_SECRET =
      'test-only-otp-secret-that-is-at-least-32-characters';
  });

  afterAll(() => {
    if (originalSecret === undefined) {
      delete process.env.OTP_HASH_SECRET;
    } else {
      process.env.OTP_HASH_SECRET = originalSecret;
    }
  });

  it('generates six-digit codes', () => {
    for (let index = 0; index < 50; index += 1) {
      expect(otp.generateCode()).toMatch(/^\d{6}$/);
    }
  });

  it('stores a keyed hash and compares it safely', () => {
    const code = '042731';
    const hash = otp.hash(code);

    expect(hash).toMatch(/^[a-f0-9]{64}$/);
    expect(hash).not.toContain(code);
    expect(otp.matches(code, hash)).toBe(true);
    expect(otp.matches('042732', hash)).toBe(false);
    expect(otp.matches(code, 'not-a-hash')).toBe(false);
  });

  it('requires a sufficiently long secret', () => {
    process.env.OTP_HASH_SECRET = 'too-short';

    expect(() => otp.hash('123456')).toThrow(
      'OTP_HASH_SECRET must be at least 32 characters',
    );
  });
});
