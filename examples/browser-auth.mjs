import {
  base64url,
  compactDecrypt,
  createRemoteJWKSet,
  exportJWK,
  generateKeyPair,
  jwtVerify,
} from 'jose';

export async function createAuthClient() {
  const keys = await generateKeyPair('ECDH-ES', {
    crv: 'P-256',
    extractable: false,
  });
  const publicKey = base64url.encode(
    JSON.stringify(await exportJWK(keys.publicKey)),
  );
  const serverKeys = createRemoteJWKSet(
    new URL('/auth/jwks', window.location.origin),
  );
  async function post(path, body) {
    const response = await fetch('/auth/' + path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-Timezone': Intl.DateTimeFormat().resolvedOptions().timeZone,
        'X-Profile-Key': publicKey,
      },
      body: JSON.stringify(body),
    });
    const result = await response.json();
    if (!response.ok)
      throw new Error(result.message || 'Authentication failed');
    return result;
  }
  async function readProfile(accessToken) {
    const { payload } = await jwtVerify(accessToken, serverKeys, {
      algorithms: ['ES256'],
      issuer: 'kicks-store',
      audience: 'kicks-access',
      typ: 'access+jwt',
      requiredClaims: ['sub', 'sid', 'exp', 'iat', 'profile'],
    });
    const { plaintext } = await compactDecrypt(
      payload.profile,
      keys.privateKey,
      {
        keyManagementAlgorithms: ['ECDH-ES'],
        contentEncryptionAlgorithms: ['A256GCM'],
      },
    );
    const profile = JSON.parse(new TextDecoder().decode(plaintext));
    if (profile.id !== payload.sub) throw new Error('Unexpected profile');
    return profile;
  }
  return {
    confirm: (email, code) => post('otp/verify', { email, code }),
    login: (email, password) => post('login', { email, password }),
    verifyLogin: (email, code) => post('login/otp/verify', { email, code }),
    refresh: (refreshToken) => post('refresh', { refreshToken }),
    readProfile,
  };
}
