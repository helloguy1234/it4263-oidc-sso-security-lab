import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export function generateRsaSigningKeys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicExponent: 0x10001,
  });

  const rawJwk = publicKey.export({ format: 'jwk' });
  // RFC 7638 JWK Thumbprint (lexicographical key order: e, kty, n)
  const thumbprint = crypto
    .createHash('sha256')
    .update(JSON.stringify({ e: rawJwk.e, kty: rawJwk.kty, n: rawJwk.n }), 'utf8')
    .digest('base64url');

  const kid = `op-rsa-${thumbprint.slice(0, 12)}`;

  const publicJwk = {
    kty: rawJwk.kty,
    n: rawJwk.n,
    e: rawJwk.e,
    kid,
    alg: 'RS256',
    use: 'sig',
  };

  return { publicKey, privateKey, kid, publicJwk };
}

export function signJwtRs256(header, payload, privateKey) {
  const h = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
  const p = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signingInput = `${h}.${p}`;
  const sig = crypto
    .sign('RSA-SHA256', Buffer.from(signingInput, 'ascii'), privateKey)
    .toString('base64url');
  return `${signingInput}.${sig}`;
}

export function decodeJwtParts(token) {
  if (typeof token !== 'string') {
    throw new Error('Token must be a string');
  }
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1]) {
    throw new Error('Malformed compact JWS');
  }
  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  if (!header || typeof header !== 'object' || Array.isArray(header)) {
    throw new Error('Invalid JWT header');
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Invalid JWT payload');
  }
  return { parts, header, payload, signingInput: `${parts[0]}.${parts[1]}`, sigPart: parts[2] };
}

export function verifyJwtRs256Signature(token, publicKey) {
  const decoded = decodeJwtParts(token);
  if (decoded.header.alg !== 'RS256') {
    return { valid: false, reason: 'unsupported_alg', decoded };
  }
  if (!decoded.sigPart) {
    return { valid: false, reason: 'invalid_signature', decoded };
  }
  const sigBuf = Buffer.from(decoded.sigPart, 'base64url');
  const ok = crypto.verify(
    'RSA-SHA256',
    Buffer.from(decoded.signingInput, 'ascii'),
    publicKey,
    sigBuf
  );
  return { valid: ok, reason: ok ? null : 'invalid_signature', decoded };
}

export function computeAtHash(accessToken) {
  // OIDC Core 1.0 §3.1.3.6: SHA-256 of ASCII octets -> left-most 128 bits (16 bytes) -> base64url
  return crypto
    .createHash('sha256')
    .update(accessToken, 'ascii')
    .digest()
    .subarray(0, 16)
    .toString('base64url');
}

export function computePkceS256(codeVerifier) {
  return crypto
    .createHash('sha256')
    .update(codeVerifier, 'ascii')
    .digest('base64url');
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length === 0) return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

export function parseCookies(cookieHeader) {
  const result = {};
  if (typeof cookieHeader !== 'string' || !cookieHeader.trim()) return result;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const rawVal = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      result[key] = decodeURIComponent(rawVal);
    } catch {
      result[key] = rawVal;
    }
  }
  return result;
}

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export async function readBodyText(req, maxBytes = 65536) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      const err = new Error('Request body too large');
      err.statusCode = 413;
      throw err;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

export function createJsonlLogger(logPath, component) {
  if (typeof logPath !== 'string' || !logPath.trim()) {
    return () => {};
  }
  const normalized = logPath.trim().toLowerCase();
  if (
    normalized === 'nul' ||
    normalized === '\\\\.\\nul' ||
    normalized === '/dev/null' ||
    path.win32.basename(normalized) === 'nul'
  ) {
    return () => {};
  }
  fs.mkdirSync(path.dirname(logPath), { recursive: true });
  return function writeLog(entry) {
    const record = {
      ts: new Date().toISOString(),
      component,
      ...entry,
    };
    fs.appendFileSync(logPath, JSON.stringify(record) + '\n', 'utf8');
    if (process.env.CONSOLE_LOG === '1') {
      process.stdout.write(`[${component}] ${record.event || ''} ${record.method || ''} ${record.path || ''} status=${record.status ?? ''}\n`);
    }
  };
}
