import http from 'node:http';
import crypto from 'node:crypto';
import { generateRsaSigningKeys, signJwtRs256, computeAtHash } from './oidc_crypto.mjs';

const host = process.env.TAMPER_HOST || '127.0.0.1';
const port = Number(process.env.TAMPER_PORT || 4100);
const issuer = `http://${host}:${port}`;
const signingKey = generateRsaSigningKeys();

let activeMode = process.env.TAMPER_MODE || 'nonce_mismatch';
const codes = new Map();

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
  });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', issuer);
  const method = req.method || 'GET';

  if (method === 'GET' && url.pathname === '/health') {
    return sendJson(res, 200, { status: 'ok', component: 'tamper_op', mode: activeMode, issuer });
  }

  if (method === 'GET' && url.pathname === '/__set_mode') {
    activeMode = url.searchParams.get('mode') || 'nonce_mismatch';
    return sendJson(res, 200, { mode: activeMode });
  }

  if (method === 'GET' && url.pathname === '/.well-known/openid-configuration') {
    return sendJson(res, 200, {
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      userinfo_endpoint: `${issuer}/userinfo`,
      jwks_uri: `${issuer}/jwks`,
      end_session_endpoint: `${issuer}/logout`,
      response_types_supported: ['code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      scopes_supported: ['openid', 'profile', 'email'],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
      code_challenge_methods_supported: ['S256'],
    });
  }

  if (method === 'GET' && url.pathname === '/jwks') {
    return sendJson(res, 200, { keys: [signingKey.publicJwk] });
  }

  if (method === 'GET' && url.pathname === '/authorize') {
    const clientId = url.searchParams.get('client_id') || 'rp1-portal';
    const redirectUri = url.searchParams.get('redirect_uri') || '';
    const state = url.searchParams.get('state') || '';
    const nonce = url.searchParams.get('nonce') || '';
    const code = `rogue_${activeMode}_${crypto.randomBytes(12).toString('base64url')}`;
    codes.set(code, { clientId, redirectUri, state, nonce, mode: activeMode });
    const target = new URL(redirectUri);
    target.searchParams.set('code', code);
    target.searchParams.set('state', state);
    res.writeHead(302, { Location: target.toString(), 'Cache-Control': 'no-store', 'Content-Length': '0' });
    return res.end();
  }

  if (method === 'POST' && url.pathname === '/token') {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
    const code = form.get('code') || '';
    const rec = codes.get(code);
    if (!rec) {
      return sendJson(res, 400, { error: 'invalid_grant' });
    }
    codes.delete(code);

    const accessToken = crypto.randomBytes(24).toString('base64url');
    const nowSec = Math.floor(Date.now() / 1000);
    const payload = {
      iss: issuer,
      sub: 'hust-sv-20220001',
      aud: rec.mode === 'cross_rp_aud' ? 'rp1-portal' : rec.clientId,
      exp: nowSec + 300,
      iat: nowSec,
      auth_time: nowSec,
      nonce: rec.mode === 'nonce_mismatch' ? 'ATTACKER_FORGED_NONCE' : rec.nonce,
      at_hash: computeAtHash(accessToken),
      sid: 'rogue-sid-1',
      jti: crypto.randomUUID(),
    };

    let idToken = signJwtRs256(
      { alg: 'RS256', typ: 'JWT', kid: signingKey.kid },
      payload,
      signingKey.privateKey
    );

    if (rec.mode === 'tampered_signature') {
      const parts = idToken.split('.');
      const flipped = parts[2][0] === 'A' ? 'B' : 'A';
      idToken = `${parts[0]}.${parts[1]}.${flipped}${parts[2].slice(1)}`;
    } else if (rec.mode === 'alg_none') {
      const h = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' }), 'utf8').toString('base64url');
      const p = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
      idToken = `${h}.${p}.`;
    }

    return sendJson(res, 200, {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: 900,
      id_token: idToken,
      scope: 'openid profile email',
    });
  }

  if ((method === 'GET' || method === 'POST') && url.pathname === '/userinfo') {
    return sendJson(res, 200, {
      sub: 'hust-sv-20220001',
      name: 'Nguyễn Văn An',
      preferred_username: 'sv001',
      student_id: '20220001',
      email: 'an.nv220001@sis.hust.edu.vn',
      email_verified: true,
      role: 'student',
      department: 'SoICT - HUST',
    });
  }

  return sendJson(res, 404, { error: 'not_found' });
});

server.listen(port, host, () => {});

const shutdown = () => {
  server.closeAllConnections?.();
  server.close(() => process.exit(0));
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
