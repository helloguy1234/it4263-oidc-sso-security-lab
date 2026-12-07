import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import {
  generateRsaSigningKeys,
  signJwtRs256,
  computeAtHash,
} from './oidc_crypto.mjs';
import {
  verifyIdToken,
  verifyLogoutToken,
  TokenVerificationError,
} from './rp_core.mjs';

function makeStaticJwksCache(keyMap) {
  return {
    async getKey(kid) {
      return keyMap.get(kid) || null;
    },
  };
}

function makeBaseIdPayload(nowSec, accessToken, overrides = {}) {
  return {
    iss: 'http://127.0.0.1:4000',
    sub: 'hust-sv-20220001',
    aud: 'rp1-portal',
    exp: nowSec + 300,
    iat: nowSec,
    auth_time: nowSec - 5,
    nonce: 'nonce-valid-123',
    at_hash: computeAtHash(accessToken),
    sid: 'sid-uuid-1',
    jti: 'jti-uuid-1',
    ...overrides,
  };
}

test('verifyIdToken accepts valid RS256 ID token', async () => {
  const keys = generateRsaSigningKeys();
  const jwksCache = makeStaticJwksCache(new Map([[keys.kid, keys.publicKey]]));
  const nowSec = Math.floor(Date.now() / 1000);
  const accessToken = 'valid-access-token-abc123';
  const jwt = signJwtRs256(
    { alg: 'RS256', typ: 'JWT', kid: keys.kid },
    makeBaseIdPayload(nowSec, accessToken),
    keys.privateKey
  );

  const res = await verifyIdToken(jwt, {
    expectedIssuer: 'http://127.0.0.1:4000',
    clientId: 'rp1-portal',
    expectedNonce: 'nonce-valid-123',
    accessToken,
    jwksCache,
    nowSec,
  });
  assert.equal(res.payload.sub, 'hust-sv-20220001');
  assert.equal(res.header.alg, 'RS256');
});

test('verifyIdToken rejects alg=none (RFC 8725)', async () => {
  const keys = generateRsaSigningKeys();
  const jwksCache = makeStaticJwksCache(new Map([[keys.kid, keys.publicKey]]));
  const nowSec = Math.floor(Date.now() / 1000);
  const accessToken = 'at-1';
  const h = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT', kid: keys.kid })).toString('base64url');
  const p = Buffer.from(JSON.stringify(makeBaseIdPayload(nowSec, accessToken))).toString('base64url');
  const jwt = `${h}.${p}.fake`;

  await assert.rejects(
    verifyIdToken(jwt, {
      expectedIssuer: 'http://127.0.0.1:4000',
      clientId: 'rp1-portal',
      expectedNonce: 'nonce-valid-123',
      accessToken,
      jwksCache,
      nowSec,
    }),
    (err) => err instanceof TokenVerificationError && err.code === 'unsupported_alg'
  );
});

test('verifyIdToken rejects HS256 key confusion', async () => {
  const keys = generateRsaSigningKeys();
  const jwksCache = makeStaticJwksCache(new Map([[keys.kid, keys.publicKey]]));
  const nowSec = Math.floor(Date.now() / 1000);
  const accessToken = 'at-2';
  const h = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT', kid: keys.kid })).toString('base64url');
  const p = Buffer.from(JSON.stringify(makeBaseIdPayload(nowSec, accessToken))).toString('base64url');
  const sig = crypto.createHmac('sha256', 'secret').update(`${h}.${p}`).digest('base64url');

  await assert.rejects(
    verifyIdToken(`${h}.${p}.${sig}`, {
      expectedIssuer: 'http://127.0.0.1:4000',
      clientId: 'rp1-portal',
      expectedNonce: 'nonce-valid-123',
      accessToken,
      jwksCache,
      nowSec,
    }),
    (err) => err instanceof TokenVerificationError && err.code === 'unsupported_alg'
  );
});

test('verifyIdToken rejects tampered signature', async () => {
  const keys = generateRsaSigningKeys();
  const jwksCache = makeStaticJwksCache(new Map([[keys.kid, keys.publicKey]]));
  const nowSec = Math.floor(Date.now() / 1000);
  const accessToken = 'at-3';
  const jwt = signJwtRs256(
    { alg: 'RS256', typ: 'JWT', kid: keys.kid },
    makeBaseIdPayload(nowSec, accessToken),
    keys.privateKey
  );
  const parts = jwt.split('.');
  const flipChar = parts[2][0] === 'A' ? 'B' : 'A';
  const tampered = `${parts[0]}.${parts[1]}.${flipChar}${parts[2].slice(1)}`;

  await assert.rejects(
    verifyIdToken(tampered, {
      expectedIssuer: 'http://127.0.0.1:4000',
      clientId: 'rp1-portal',
      expectedNonce: 'nonce-valid-123',
      accessToken,
      jwksCache,
      nowSec,
    }),
    (err) => err instanceof TokenVerificationError && err.code === 'invalid_signature'
  );
});

test('verifyIdToken rejects nonce mismatch', async () => {
  const keys = generateRsaSigningKeys();
  const jwksCache = makeStaticJwksCache(new Map([[keys.kid, keys.publicKey]]));
  const nowSec = Math.floor(Date.now() / 1000);
  const accessToken = 'at-4';
  const jwt = signJwtRs256(
    { alg: 'RS256', typ: 'JWT', kid: keys.kid },
    makeBaseIdPayload(nowSec, accessToken, { nonce: 'wrong-nonce' }),
    keys.privateKey
  );

  await assert.rejects(
    verifyIdToken(jwt, {
      expectedIssuer: 'http://127.0.0.1:4000',
      clientId: 'rp1-portal',
      expectedNonce: 'nonce-valid-123',
      accessToken,
      jwksCache,
      nowSec,
    }),
    (err) => err instanceof TokenVerificationError && err.code === 'nonce_mismatch'
  );
});

test('verifyIdToken rejects wrong issuer, wrong audience, expired exp, bad at_hash, unknown kid', async () => {
  const keys = generateRsaSigningKeys();
  const jwksCache = makeStaticJwksCache(new Map([[keys.kid, keys.publicKey]]));
  const nowSec = Math.floor(Date.now() / 1000);
  const accessToken = 'at-5';

  const cases = [
    {
      name: 'invalid_issuer',
      header: { alg: 'RS256', typ: 'JWT', kid: keys.kid },
      payload: makeBaseIdPayload(nowSec, accessToken, { iss: 'http://127.0.0.1:9999' }),
    },
    {
      name: 'invalid_aud',
      header: { alg: 'RS256', typ: 'JWT', kid: keys.kid },
      payload: makeBaseIdPayload(nowSec, accessToken, { aud: 'rp2-docs' }),
    },
    {
      name: 'token_expired',
      header: { alg: 'RS256', typ: 'JWT', kid: keys.kid },
      payload: makeBaseIdPayload(nowSec, accessToken, { exp: nowSec - 120, iat: nowSec - 420 }),
    },
    {
      name: 'invalid_at_hash',
      header: { alg: 'RS256', typ: 'JWT', kid: keys.kid },
      payload: makeBaseIdPayload(nowSec, accessToken, { at_hash: 'tamperedAtHash12345' }),
    },
    {
      name: 'unknown_kid',
      header: { alg: 'RS256', typ: 'JWT', kid: 'non-existent-kid' },
      payload: makeBaseIdPayload(nowSec, accessToken),
    },
  ];

  for (const tc of cases) {
    const jwt = signJwtRs256(tc.header, tc.payload, keys.privateKey);
    await assert.rejects(
      verifyIdToken(jwt, {
        expectedIssuer: 'http://127.0.0.1:4000',
        clientId: 'rp1-portal',
        expectedNonce: 'nonce-valid-123',
        accessToken,
        jwksCache,
        nowSec,
      }),
      (err) => err instanceof TokenVerificationError && err.code === tc.name
    );
  }
});

test('verifyLogoutToken validates logout+jwt and rejects nonce or replayed jti', async () => {
  const keys = generateRsaSigningKeys();
  const jwksCache = makeStaticJwksCache(new Map([[keys.kid, keys.publicKey]]));
  const nowSec = Math.floor(Date.now() / 1000);
  const seenJtis = new Map();

  const validLogoutJwt = signJwtRs256(
    { alg: 'RS256', typ: 'logout+jwt', kid: keys.kid },
    {
      iss: 'http://127.0.0.1:4000',
      sub: 'hust-sv-20220001',
      aud: 'rp1-portal',
      iat: nowSec,
      jti: 'logout-jti-1',
      sid: 'sid-uuid-1',
      events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
    },
    keys.privateKey
  );

  const verified = await verifyLogoutToken(validLogoutJwt, {
    expectedIssuer: 'http://127.0.0.1:4000',
    clientId: 'rp1-portal',
    jwksCache,
    seenJtis,
    nowSec,
  });
  assert.equal(verified.payload.jti, 'logout-jti-1');
  seenJtis.set('logout-jti-1', Date.now());

  // Replayed jti
  await assert.rejects(
    verifyLogoutToken(validLogoutJwt, {
      expectedIssuer: 'http://127.0.0.1:4000',
      clientId: 'rp1-portal',
      jwksCache,
      seenJtis,
      nowSec,
    }),
    (err) => err instanceof TokenVerificationError && err.code === 'replayed_jti'
  );

  // Prohibited nonce in logout_token
  const badNonceLogoutJwt = signJwtRs256(
    { alg: 'RS256', typ: 'logout+jwt', kid: keys.kid },
    {
      iss: 'http://127.0.0.1:4000',
      sub: 'hust-sv-20220001',
      aud: 'rp1-portal',
      iat: nowSec,
      jti: 'logout-jti-2',
      nonce: 'should-not-exist',
      events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
    },
    keys.privateKey
  );
  await assert.rejects(
    verifyLogoutToken(badNonceLogoutJwt, {
      expectedIssuer: 'http://127.0.0.1:4000',
      clientId: 'rp1-portal',
      jwksCache,
      seenJtis,
      nowSec,
    }),
    (err) => err instanceof TokenVerificationError && err.code === 'nonce_prohibited_in_logout_token'
  );
});

test('verifyIdToken and verifyLogoutToken reject future nbf (token_not_yet_valid)', async () => {
  const keys = generateRsaSigningKeys();
  const jwksCache = makeStaticJwksCache(new Map([[keys.kid, keys.publicKey]]));
  const nowSec = Math.floor(Date.now() / 1000);
  const accessToken = 'at-nbf';

  const futureIdJwt = signJwtRs256(
    { alg: 'RS256', typ: 'JWT', kid: keys.kid },
    makeBaseIdPayload(nowSec, accessToken, { nbf: nowSec + 3600 }),
    keys.privateKey
  );
  await assert.rejects(
    verifyIdToken(futureIdJwt, {
      expectedIssuer: 'http://127.0.0.1:4000',
      clientId: 'rp1-portal',
      expectedNonce: 'nonce-valid-123',
      accessToken,
      jwksCache,
      nowSec,
    }),
    (err) => err instanceof TokenVerificationError && err.code === 'token_not_yet_valid'
  );

  const nonNumericNbfIdJwt = signJwtRs256(
    { alg: 'RS256', typ: 'JWT', kid: keys.kid },
    makeBaseIdPayload(nowSec, accessToken, { nbf: 'later' }),
    keys.privateKey
  );
  await assert.rejects(
    verifyIdToken(nonNumericNbfIdJwt, {
      expectedIssuer: 'http://127.0.0.1:4000',
      clientId: 'rp1-portal',
      expectedNonce: 'nonce-valid-123',
      accessToken,
      jwksCache,
      nowSec,
    }),
    (err) => err instanceof TokenVerificationError && err.code === 'token_not_yet_valid'
  );

  const futureLogoutJwt = signJwtRs256(
    { alg: 'RS256', typ: 'logout+jwt', kid: keys.kid },
    {
      iss: 'http://127.0.0.1:4000',
      sub: 'hust-sv-20220001',
      aud: 'rp1-portal',
      iat: nowSec,
      nbf: nowSec + 3600,
      jti: 'logout-jti-nbf',
      sid: 'sid-uuid-1',
      events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
    },
    keys.privateKey
  );
  await assert.rejects(
    verifyLogoutToken(futureLogoutJwt, {
      expectedIssuer: 'http://127.0.0.1:4000',
      clientId: 'rp1-portal',
      jwksCache,
      seenJtis: new Map(),
      nowSec,
    }),
    (err) => err instanceof TokenVerificationError && err.code === 'token_not_yet_valid'
  );
});

test('verifyIdToken enforces azp unconditionally across string, single-element, and multi-element aud', async () => {
  const keys = generateRsaSigningKeys();
  const jwksCache = makeStaticJwksCache(new Map([[keys.kid, keys.publicKey]]));
  const nowSec = Math.floor(Date.now() / 1000);
  const accessToken = 'at-azp';

  const mismatchCases = [
    { aud: 'rp1-portal', azp: 'evil-client' },
    { aud: ['rp1-portal'], azp: 'evil-client' },
    { aud: ['rp1-portal', 'rp2-docs'], azp: 'rp2-docs' },
    { aud: 'rp1-portal', azp: 12345 },
  ];

  for (const overrides of mismatchCases) {
    const jwt = signJwtRs256(
      { alg: 'RS256', typ: 'JWT', kid: keys.kid },
      makeBaseIdPayload(nowSec, accessToken, overrides),
      keys.privateKey
    );
    await assert.rejects(
      verifyIdToken(jwt, {
        expectedIssuer: 'http://127.0.0.1:4000',
        clientId: 'rp1-portal',
        expectedNonce: 'nonce-valid-123',
        accessToken,
        jwksCache,
        nowSec,
      }),
      (err) => err instanceof TokenVerificationError && err.code === 'invalid_aud'
    );
  }

  for (const overrides of [
    { aud: 'rp1-portal', azp: 'rp1-portal' },
    { aud: ['rp1-portal'], azp: 'rp1-portal' },
  ]) {
    const jwt = signJwtRs256(
      { alg: 'RS256', typ: 'JWT', kid: keys.kid },
      makeBaseIdPayload(nowSec, accessToken, overrides),
      keys.privateKey
    );
    const verified = await verifyIdToken(jwt, {
      expectedIssuer: 'http://127.0.0.1:4000',
      clientId: 'rp1-portal',
      expectedNonce: 'nonce-valid-123',
      accessToken,
      jwksCache,
      nowSec,
    });
    assert.equal(verified.payload.azp, 'rp1-portal');
  }
});

test('verifyLogoutToken rejects mismatched header.typ (invalid_logout_token_typ)', async () => {
  const keys = generateRsaSigningKeys();
  const jwksCache = makeStaticJwksCache(new Map([[keys.kid, keys.publicKey]]));
  const nowSec = Math.floor(Date.now() / 1000);

  const wrongTypJwt = signJwtRs256(
    { alg: 'RS256', typ: 'JWT', kid: keys.kid },
    {
      iss: 'http://127.0.0.1:4000',
      sub: 'hust-sv-20220001',
      aud: 'rp1-portal',
      iat: nowSec,
      jti: 'logout-jti-wrong-typ',
      sid: 'sid-uuid-1',
      events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
    },
    keys.privateKey
  );
  await assert.rejects(
    verifyLogoutToken(wrongTypJwt, {
      expectedIssuer: 'http://127.0.0.1:4000',
      clientId: 'rp1-portal',
      jwksCache,
      seenJtis: new Map(),
      nowSec,
    }),
    (err) => err instanceof TokenVerificationError && err.code === 'invalid_logout_token_typ'
  );
});

test('verifyIdToken rejects alg=none with empty signature segment (RFC 7519/8725)', async () => {
  const keys = generateRsaSigningKeys();
  const jwksCache = makeStaticJwksCache(new Map([[keys.kid, keys.publicKey]]));
  const nowSec = Math.floor(Date.now() / 1000);
  const accessToken = 'at-none-empty';
  const h = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(makeBaseIdPayload(nowSec, accessToken))).toString('base64url');
  const jwt = `${h}.${p}.`;

  await assert.rejects(
    verifyIdToken(jwt, {
      expectedIssuer: 'http://127.0.0.1:4000',
      clientId: 'rp1-portal',
      expectedNonce: 'nonce-valid-123',
      accessToken,
      jwksCache,
      nowSec,
    }),
    (err) => err instanceof TokenVerificationError && err.code === 'unsupported_alg'
  );
});

test('verifyIdToken rejects cross-RP ID token (aud=rp1-portal presented to rp2-docs)', async () => {
  const keys = generateRsaSigningKeys();
  const jwksCache = makeStaticJwksCache(new Map([[keys.kid, keys.publicKey]]));
  const nowSec = Math.floor(Date.now() / 1000);
  const accessToken = 'at-cross-rp';
  const jwt = signJwtRs256(
    { alg: 'RS256', typ: 'JWT', kid: keys.kid },
    makeBaseIdPayload(nowSec, accessToken, { aud: 'rp1-portal' }),
    keys.privateKey
  );

  await assert.rejects(
    verifyIdToken(jwt, {
      expectedIssuer: 'http://127.0.0.1:4000',
      clientId: 'rp2-docs',
      expectedNonce: 'nonce-valid-123',
      accessToken,
      jwksCache,
      nowSec,
    }),
    (err) => err instanceof TokenVerificationError && err.code === 'invalid_aud'
  );
});

test('verifyIdToken baseline profile demonstrates regression when guards are disabled', async () => {
  const keys = generateRsaSigningKeys();
  const jwksCache = makeStaticJwksCache(new Map([[keys.kid, keys.publicKey]]));
  const nowSec = Math.floor(Date.now() / 1000);
  const accessToken = 'at-baseline';

  const h = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(
    JSON.stringify(makeBaseIdPayload(nowSec, accessToken, { aud: 'rp1-portal', nonce: 'wrong-nonce' }))
  ).toString('base64url');
  const algNoneCrossRpJwt = `${h}.${p}.`;

  const res = await verifyIdToken(algNoneCrossRpJwt, {
    expectedIssuer: 'http://127.0.0.1:4000',
    clientId: 'rp2-docs',
    expectedNonce: 'nonce-valid-123',
    accessToken,
    jwksCache,
    nowSec,
    securityProfile: 'baseline',
  });
  assert.equal(res.header.alg, 'none');
  assert.equal(res.payload.aud, 'rp1-portal');
});
