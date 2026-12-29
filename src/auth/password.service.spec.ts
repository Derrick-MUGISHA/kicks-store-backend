import { PasswordService } from './password.service.js';

describe('PasswordService', () => {
  const passwords = new PasswordService();
  const password = 'CorrectHorseBatteryStaple!';

  it('hashes and verifies a password with Argon2id', async () => {
    const hash = await passwords.hash(password);

    expect(hash).toMatch(/^\$argon2id\$v=19\$m=65536,t=3,p=1\$/);
    expect(hash).not.toContain(password);
    await expect(passwords.verify(password, hash)).resolves.toBe(true);
    await expect(passwords.verify('WrongPassword!', hash)).resolves.toBe(false);
  });

  it('uses a unique salt for every hash', async () => {
    const first = await passwords.hash(password);
    const second = await passwords.hash(password);

    expect(first).not.toBe(second);
    await expect(passwords.verify(password, first)).resolves.toBe(true);
    await expect(passwords.verify(password, second)).resolves.toBe(true);
  });

  it('rejects malformed encoded hashes', async () => {
    await expect(passwords.verify(password, 'not-a-hash')).resolves.toBe(false);
    await expect(
      passwords.verify(
        password,
        '$argon2id$v=19$m=999999999,t=3,p=1$c2FsdA$aGFzaA',
      ),
    ).resolves.toBe(false);
  });
});
