import http from 'node:http';
import crypto from 'node:crypto';
import { getSecurityProfile } from './lab_config.mjs';
import {
  decodeJwtParts,
  computeAtHash,
  computePkceS256,
  timingSafeEqualStr,
  parseCookies,
  escapeHtml,
  readBodyText,
  createJsonlLogger,
} from './oidc_crypto.mjs';

export class TokenVerificationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'TokenVerificationError';
    this.code = code;
  }
}

export class OidcDiscoveryClient {
  constructor(expectedIssuer, writeLog = () => {}, ttlMs = 300_000) {
    this.expectedIssuer = expectedIssuer.replace(/\/+$/, '');
    this.writeLog = writeLog;
    this.ttlMs = ttlMs;
    this.cached = null;
    this.fetchedAt = 0;
    this.inflight = null;
  }

  async getMetadata(force = false) {
    if (!force && this.cached && Date.now() - this.fetchedAt < this.ttlMs) {
      return this.cached;
    }
    if (this.inflight) {
      return this.inflight;
    }
    this.inflight = (async () => {
      const url = `${this.expectedIssuer}/.well-known/openid-configuration`;
      const res = await fetch(url, {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) {
        throw new Error(`Discovery fetch failed with HTTP ${res.status}`);
      }
      const doc = await res.json();
      if (!doc || typeof doc !== 'object') {
        throw new Error('Invalid discovery JSON');
      }
      if (doc.issuer !== this.expectedIssuer) {
        throw new Error(`Discovery issuer mismatch: expected ${this.expectedIssuer}, got ${doc.issuer}`);
      }
      const requiredEndpoints = [
        'authorization_endpoint',
        'token_endpoint',
        'userinfo_endpoint',
        'jwks_uri',
        'end_session_endpoint',
      ];
      for (const ep of requiredEndpoints) {
        if (typeof doc[ep] !== 'string' || !/^https?:\/\//.test(doc[ep])) {
          throw new Error(`Discovery missing or invalid ${ep}`);
        }
      }
      if (!Array.isArray(doc.id_token_signing_alg_values_supported) ||
          !doc.id_token_signing_alg_values_supported.includes('RS256')) {
        throw new Error('Discovery does not support RS256');
      }
      this.cached = doc;
      this.fetchedAt = Date.now();
      this.writeLog({
        event: 'discovery_cached',
        method: 'GET',
        path: url,
        status: 200,
        details: { issuer: doc.issuer, jwks_uri: doc.jwks_uri },
      });
      return doc;
    })();

    try {
      return await this.inflight;
    } finally {
      this.inflight = null;
    }
  }
}

export class JwksCache {
  constructor(discoveryClient, writeLog = () => {}, ttlMs = 300_000, forcedCooldownMs = 5000) {
    this.discoveryClient = discoveryClient;
    this.writeLog = writeLog;
    this.ttlMs = ttlMs;
    this.forcedCooldownMs = forcedCooldownMs;
    this.keyMap = new Map();
    this.fetchedAt = 0;
    this.lastForcedRefreshAt = 0;
    this.inflight = null;
  }

  async _refresh() {
    if (this.inflight) return this.inflight;
    this.inflight = (async () => {
      const meta = await this.discoveryClient.getMetadata();
      const res = await fetch(meta.jwks_uri, {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) {
        throw new Error(`JWKS fetch failed with HTTP ${res.status}`);
      }
      const body = await res.json();
      if (!body || !Array.isArray(body.keys)) {
        throw new Error('Invalid JWKS payload');
      }
      const nextMap = new Map();
      for (const jwk of body.keys) {
        if (
          jwk &&
          jwk.kty === 'RSA' &&
          (!jwk.use || jwk.use === 'sig') &&
          (!jwk.alg || jwk.alg === 'RS256') &&
          typeof jwk.kid === 'string' &&
          jwk.kid.length > 0
        ) {
          const keyObj = crypto.createPublicKey({ key: jwk, format: 'jwk' });
          nextMap.set(jwk.kid, keyObj);
        }
      }
      this.keyMap = nextMap;
      this.fetchedAt = Date.now();
      this.writeLog({
        event: 'jwks_cached',
        method: 'GET',
        path: meta.jwks_uri,
        status: 200,
        details: { kids: Array.from(nextMap.keys()) },
      });
      return nextMap;
    })();

    try {
      return await this.inflight;
    } finally {
      this.inflight = null;
    }
  }

  async getKey(kid) {
    if (typeof kid !== 'string' || !kid) return null;
    const now = Date.now();
    const expired = now - this.fetchedAt >= this.ttlMs;
    if (!expired && this.keyMap.size > 0 && this.keyMap.has(kid)) {
      return this.keyMap.get(kid);
    }
    if (expired || this.keyMap.size === 0 || now - this.lastForcedRefreshAt >= this.forcedCooldownMs) {
      if (!expired && this.keyMap.size > 0 && !this.keyMap.has(kid)) {
        this.lastForcedRefreshAt = now;
        this.writeLog({
          event: 'jwks_unknown_kid_refresh',
          method: 'GET',
          path: '/jwks',
          status: 200,
          details: { kid },
        });
      }
      await this._refresh();
      return this.keyMap.get(kid) || null;
    }
    return this.keyMap.get(kid) || null;
  }
}

function validateAudClaim(aud, azp, clientId) {
  if (azp !== undefined && (typeof azp !== 'string' || azp !== clientId)) {
    return false;
  }
  if (typeof aud === 'string') {
    return aud === clientId;
  }
  if (Array.isArray(aud)) {
    if (!aud.includes(clientId)) return false;
    if (aud.length > 1 && azp !== clientId) return false;
    return true;
  }
  return false;
}

export async function verifyIdToken(
  idToken,
  {
    expectedIssuer,
    clientId,
    expectedNonce,
    accessToken,
    jwksCache,
    clockSkewSec = 30,
    nowSec = Math.floor(Date.now() / 1000),
    securityProfile = 'hardened',
  }
) {
  const isBaseline = securityProfile === 'baseline';
  let decoded;
  try {
    decoded = decodeJwtParts(idToken);
  } catch (err) {
    throw new TokenVerificationError('malformed_jwt', err.message);
  }

  const { header, payload, signingInput, sigPart } = decoded;

  if (!isBaseline && header.alg !== 'RS256') {
    throw new TokenVerificationError('unsupported_alg', `Unsupported alg: ${header.alg}`);
  }
  if (!isBaseline && Array.isArray(header.crit) && header.crit.length > 0) {
    throw new TokenVerificationError('unsupported_crit', 'Unsupported critical header parameters');
  }

  if (!isBaseline) {
    if (typeof header.kid !== 'string' || !header.kid) {
      throw new TokenVerificationError('missing_kid', 'JWT header missing kid');
    }

    const keyObj = await jwksCache.getKey(header.kid);
    if (!keyObj) {
      throw new TokenVerificationError('unknown_kid', `No matching JWK for kid=${header.kid}`);
    }

    if (!sigPart) {
      throw new TokenVerificationError('invalid_signature', 'RS256 signature missing');
    }
    const sigBuf = Buffer.from(sigPart, 'base64url');
    const sigOk = crypto.verify(
      'RSA-SHA256',
      Buffer.from(signingInput, 'ascii'),
      keyObj,
      sigBuf
    );
    if (!sigOk) {
      throw new TokenVerificationError('invalid_signature', 'RS256 signature verification failed');
    }
  }

  if (payload.iss !== expectedIssuer) {
    throw new TokenVerificationError('invalid_issuer', `Expected iss=${expectedIssuer}, got ${payload.iss}`);
  }
  if (!isBaseline && !validateAudClaim(payload.aud, payload.azp, clientId)) {
    throw new TokenVerificationError('invalid_aud', `Invalid aud for client_id=${clientId}`);
  }
  if (typeof payload.sub !== 'string' || !payload.sub) {
    throw new TokenVerificationError('missing_sub', 'ID Token missing sub claim');
  }
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || nowSec - clockSkewSec >= payload.exp) {
    throw new TokenVerificationError('token_expired', 'ID Token is expired');
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf) || nowSec + clockSkewSec < payload.nbf) {
      throw new TokenVerificationError('token_not_yet_valid', 'ID Token is not yet valid (nbf)');
    }
  }
  if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat) || payload.iat > nowSec + clockSkewSec) {
    throw new TokenVerificationError('invalid_iat', 'ID Token iat is invalid or in the future');
  }
  if (!isBaseline && !timingSafeEqualStr(payload.nonce, expectedNonce)) {
    throw new TokenVerificationError('nonce_mismatch', 'ID Token nonce does not match transaction nonce');
  }
  if (payload.at_hash !== undefined) {
    if (typeof accessToken !== 'string' || !accessToken) {
      throw new TokenVerificationError('invalid_at_hash', 'Missing access_token for at_hash validation');
    }
    const expectedAtHash = computeAtHash(accessToken);
    if (!timingSafeEqualStr(payload.at_hash, expectedAtHash)) {
      throw new TokenVerificationError('invalid_at_hash', 'ID Token at_hash mismatch');
    }
  }

  return { header, payload };
}

export async function verifyLogoutToken(
  logoutToken,
  { expectedIssuer, clientId, jwksCache, seenJtis, clockSkewSec = 30, nowSec = Math.floor(Date.now() / 1000) }
) {
  let decoded;
  try {
    decoded = decodeJwtParts(logoutToken);
  } catch (err) {
    throw new TokenVerificationError('malformed_jwt', err.message);
  }

  const { header, payload, signingInput, sigPart } = decoded;

  if (header.alg !== 'RS256') {
    throw new TokenVerificationError('unsupported_alg', `Unsupported alg: ${header.alg}`);
  }
  if (header.typ !== undefined && header.typ !== 'logout+jwt') {
    throw new TokenVerificationError('invalid_logout_token_typ', `Invalid logout_token typ: ${header.typ}`);
  }
  if (Array.isArray(header.crit) && header.crit.length > 0) {
    throw new TokenVerificationError('unsupported_crit', 'Unsupported critical header parameters');
  }
  if (typeof header.kid !== 'string' || !header.kid) {
    throw new TokenVerificationError('missing_kid', 'JWT header missing kid');
  }

  const keyObj = await jwksCache.getKey(header.kid);
  if (!keyObj) {
    throw new TokenVerificationError('unknown_kid', `No matching JWK for kid=${header.kid}`);
  }

  const sigBuf = Buffer.from(sigPart, 'base64url');
  const sigOk = crypto.verify(
    'RSA-SHA256',
    Buffer.from(signingInput, 'ascii'),
    keyObj,
    sigBuf
  );
  if (!sigOk) {
    throw new TokenVerificationError('invalid_signature', 'RS256 signature verification failed');
  }

  if (payload.iss !== expectedIssuer) {
    throw new TokenVerificationError('invalid_issuer', `Expected iss=${expectedIssuer}, got ${payload.iss}`);
  }
  if (!validateAudClaim(payload.aud, payload.azp, clientId)) {
    throw new TokenVerificationError('invalid_aud', `Invalid aud for client_id=${clientId}`);
  }
  if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat) || payload.iat > nowSec + clockSkewSec) {
    throw new TokenVerificationError('invalid_iat', 'Logout Token iat is invalid');
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf) || nowSec + clockSkewSec < payload.nbf) {
      throw new TokenVerificationError('token_not_yet_valid', 'Logout Token is not yet valid (nbf)');
    }
  }
  if (payload.exp !== undefined) {
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || nowSec - clockSkewSec >= payload.exp) {
      throw new TokenVerificationError('token_expired', 'Logout Token is expired');
    }
  }
  if ('nonce' in payload) {
    throw new TokenVerificationError('nonce_prohibited_in_logout_token', 'Logout Token must NOT contain nonce');
  }
  const eventObj = payload.events?.['http://schemas.openid.net/event/backchannel-logout'];
  if (!payload.events || typeof payload.events !== 'object' || !eventObj || typeof eventObj !== 'object') {
    throw new TokenVerificationError('invalid_logout_events', 'Logout Token missing backchannel-logout event');
  }
  if ((typeof payload.sub !== 'string' || !payload.sub) && (typeof payload.sid !== 'string' || !payload.sid)) {
    throw new TokenVerificationError('missing_sub_or_sid', 'Logout Token must include sub or sid');
  }
  if (typeof payload.jti !== 'string' || !payload.jti) {
    throw new TokenVerificationError('missing_jti', 'Logout Token missing jti');
  }
  if (seenJtis && seenJtis.has(payload.jti)) {
    throw new TokenVerificationError('replayed_jti', 'Logout Token jti already consumed');
  }

  return { header, payload };
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Pragma': 'no-cache',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    ...extraHeaders,
  });
  res.end(body);
}

function sendHtml(res, status, html, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Pragma': 'no-cache',
    'Content-Length': Buffer.byteLength(html, 'utf8'),
    ...extraHeaders,
  });
  res.end(html);
}

function sendRedirect(res, location, extraHeaders = {}) {
  res.writeHead(302, {
    Location: location,
    'Cache-Control': 'no-store',
    'Pragma': 'no-cache',
    'Content-Length': '0',
    ...extraHeaders,
  });
  res.end();
}

export function renderRpDashboardHtml(config, session) {
  const claims = session.idClaims;
  const userinfo = session.userinfo;
  const modulesHtml = config.quickModules
    .map((m) => `<div class="mod-item">${escapeHtml(m)}</div>`)
    .join('');

  return `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(config.appCode)} — ${escapeHtml(config.client_name)}</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
      background: #F4F6F9;
      color: #1E293B;
      font-size: 14px;
      line-height: 1.45;
    }
    .topbar {
      background: ${config.brandPrimary};
      color: #FFFFFF;
      padding: 12px 28px;
      border-bottom: 4px solid ${config.brandAccent};
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .topbar-left {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .app-tag {
      background: rgba(255, 255, 255, 0.16);
      padding: 3px 10px;
      font-family: 'Consolas', monospace;
      font-size: 12.5px;
      font-weight: 700;
    }
    .app-name {
      font-size: 18px;
      font-weight: 700;
    }
    .status-pill {
      background: #E8F5E9;
      color: #1B5E20;
      padding: 4px 12px;
      font-size: 12.5px;
      font-weight: 700;
      border: 1px solid #A5D6A7;
    }
    .wrap {
      max-width: 1040px;
      margin: 18px auto;
      padding: 0 20px;
    }
    .modules-strip {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 12px;
      margin-bottom: 16px;
    }
    .mod-item {
      background: #FFFFFF;
      border: 1px solid #CBD5E1;
      border-left: 4px solid ${config.brandAccent};
      padding: 10px 14px;
      font-weight: 600;
      color: ${config.brandPrimary};
    }
    .grid-two {
      display: grid;
      grid-template-columns: 1fr 1.35fr;
      gap: 16px;
      margin-bottom: 16px;
    }
    .panel-flat {
      background: #FFFFFF;
      border: 1px solid #CBD5E1;
      padding: 16px 18px;
    }
    h2 {
      margin: 0 0 10px 0;
      font-size: 15px;
      color: ${config.brandPrimary};
      border-bottom: 2px solid #E2E8F0;
      padding-bottom: 6px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }
    th, td {
      padding: 6px 8px;
      border-bottom: 1px solid #E2E8F0;
      text-align: left;
      vertical-align: top;
    }
    th {
      width: 38%;
      color: #475569;
      font-weight: 600;
    }
    .mono {
      font-family: 'Consolas', monospace;
      font-size: 12.5px;
      overflow-wrap: anywhere;
      word-break: normal;
    }
    .actions {
      display: flex;
      justify-content: space-between;
      align-items: center;
      background: #FFFFFF;
      border: 1px solid #CBD5E1;
      padding: 12px 18px;
    }
    .btn {
      display: inline-block;
      padding: 8px 16px;
      text-decoration: none;
      font-weight: 700;
      font-size: 13.5px;
    }
    .btn-peer {
      background: ${config.brandPrimary};
      color: #FFFFFF;
    }
    .btn-logout {
      background: #B91C1C;
      color: #FFFFFF;
    }
    .origin-note {
      font-size: 12.5px;
      color: #475569;
      font-family: 'Consolas', monospace;
    }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="topbar-left">
      <span class="app-tag">${escapeHtml(config.appCode)} · ${escapeHtml(config.baseUrl)}</span>
      <span class="app-name">${escapeHtml(config.client_name)}</span>
    </div>
    <div class="status-pill">Đã xác thực OIDC SSO</div>
  </header>
  <main class="wrap">
    <div class="modules-strip">${modulesHtml}</div>
    <div class="grid-two">
      <section class="panel-flat">
        <h2>Thông tin Người dùng (/userinfo)</h2>
        <table>
          <tr><th>Họ và tên</th><td><strong>${escapeHtml(userinfo.name || claims.name || '')}</strong></td></tr>
          <tr><th>Mã sinh viên</th><td class="mono">${escapeHtml(userinfo.student_id || claims.student_id || '')}</td></tr>
          <tr><th>Tài khoản</th><td class="mono">${escapeHtml(userinfo.preferred_username || '')}</td></tr>
          <tr><th>Email</th><td class="mono">${escapeHtml(userinfo.email || '')}</td></tr>
          <tr><th>Vai trò / Đơn vị</th><td>${escapeHtml(userinfo.role || 'student')} — ${escapeHtml(userinfo.department || 'SoICT - HUST')}</td></tr>
          <tr><th>Cookie phiên cục bộ</th><td class="mono">${escapeHtml(config.sessionCookieName)} <span style="white-space: nowrap">(HttpOnly, SameSite=Lax)</span></td></tr>
        </table>
      </section>
      <section class="panel-flat">
        <h2>Xác minh ID Token &amp; Phiên OIDC</h2>
        <table>
          <tr><th>client_id</th><td class="mono">${escapeHtml(config.clientId)}</td></tr>
          <tr><th>iss (Issuer)</th><td class="mono">${escapeHtml(claims.iss)}</td></tr>
          <tr><th>aud (Audience)</th><td class="mono">${escapeHtml(Array.isArray(claims.aud) ? claims.aud.join(', ') : claims.aud)}</td></tr>
          <tr><th>sub (Subject)</th><td class="mono">${escapeHtml(claims.sub)}</td></tr>
          <tr><th>nonce</th><td class="mono">${escapeHtml(claims.nonce)}</td></tr>
          <tr><th>at_hash</th><td class="mono">${escapeHtml(claims.at_hash || '')}</td></tr>
          <tr><th>sid / auth_time</th><td class="mono">${escapeHtml(claims.sid || '')} · <span style="white-space: nowrap">${escapeHtml(claims.auth_time)}</span></td></tr>
          <tr><th>Chữ ký &amp; PKCE</th><td class="mono">${escapeHtml(session.idHeader.alg || 'RS256')} (kid=${escapeHtml(session.idHeader.kid || 'none')}) · PKCE S256</td></tr>
        </table>
      </section>
    </div>
    <div class="actions">
      <div class="origin-note">OP Issuer: ${escapeHtml(config.opIssuer)} · Access Token: ${escapeHtml(session.accessTokenMasked)}</div>
      <div>
        <a class="btn btn-peer" href="${escapeHtml(config.peerAppUrl)}">${escapeHtml(config.peerAppLabel)}</a>
        <a id="logout-btn" class="btn btn-logout" href="/logout">Đăng xuất SSO</a>
      </div>
    </div>
  </main>
</body>
</html>`;
}

export function renderRpPostLogoutHtml(config) {
  return `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(config.appCode)} — Phiên đăng nhập SSO đã kết thúc</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
      background: #F4F6F9;
      color: #1E293B;
      font-size: 14px;
      line-height: 1.5;
    }
    .topbar {
      background: ${config.brandPrimary};
      color: #FFFFFF;
      padding: 12px 28px;
      border-bottom: 4px solid ${config.brandAccent};
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .app-tag {
      background: rgba(255, 255, 255, 0.16);
      padding: 3px 10px;
      font-family: 'Consolas', monospace;
      font-size: 12.5px;
      font-weight: 700;
      margin-right: 10px;
    }
    .app-name { font-size: 18px; font-weight: 700; }
    .status-pill {
      background: #FEF2F2;
      color: #991B1B;
      padding: 4px 12px;
      font-size: 12.5px;
      font-weight: 700;
      border: 1px solid #FECACA;
    }
    .wrap {
      max-width: 780px;
      margin: 34px auto;
      background: #FFFFFF;
      border: 1px solid #CBD5E1;
      border-top: 4px solid ${config.brandPrimary};
      padding: 24px 28px;
    }
    h1 { margin: 0 0 8px; font-size: 20px; color: ${config.brandPrimary}; }
    table { width: 100%; border-collapse: collapse; margin: 16px 0 20px; font-size: 13.5px; }
    th, td { border: 1px solid #CBD5E1; padding: 8px 10px; text-align: left; }
    th { background: #F1F5F9; width: 38%; }
    .mono { font-family: 'Consolas', monospace; font-size: 12.5px; }
    .btn {
      display: inline-block;
      padding: 10px 18px;
      background: ${config.brandPrimary};
      color: #FFFFFF;
      text-decoration: none;
      font-weight: 700;
      margin-right: 10px;
    }
    .btn-alt { background: #475569; }
  </style>
</head>
<body>
  <header class="topbar">
    <div>
      <span class="app-tag">${escapeHtml(config.appCode)} · ${escapeHtml(config.baseUrl)}</span>
      <span class="app-name">${escapeHtml(config.client_name)}</span>
    </div>
    <div class="status-pill">Đã đăng xuất</div>
  </header>
  <main class="wrap">
    <h1>Phiên đăng nhập SSO đã kết thúc</h1>
    <p>Phiên cục bộ (<span class="mono">${escapeHtml(config.sessionCookieName)}</span>) và phiên SSO tập trung tại OP (<span class="mono">${escapeHtml(config.opIssuer)}</span>) đã được thu hồi.</p>
    <table>
      <tr><th>Cookie phiên cục bộ</th><td class="mono">Đã xóa (Max-Age=0)</td></tr>
      <tr><th>Back-Channel Logout</th><td>Đã đồng bộ thu hồi phiên trên các RP tham gia</td></tr>
      <tr><th>Truy cập mới</th><td>Yêu cầu xác thực lại tại Cổng OP</td></tr>
    </table>
    <div>
      <a id="login-btn" class="btn" href="/login">Đăng nhập lại qua OIDC OP</a>
      <a class="btn btn-alt" href="${escapeHtml(config.peerAppUrl)}">Kiểm tra ${escapeHtml(config.appCode === 'RP1' ? 'RP2' : 'RP1')}</a>
    </div>
  </main>
</body>
</html>`;
}

export async function createRpServer(config) {
  const securityProfile = config.securityProfile || getSecurityProfile();
  const isBaseline = securityProfile === 'baseline';
  const componentName = config.appCode.toLowerCase();
  const writeLog = createJsonlLogger(config.logFile, componentName);
  const discoveryClient = new OidcDiscoveryClient(config.opIssuer, writeLog);
  const jwksCache = new JwksCache(discoveryClient, writeLog);

  const pendingTxStore = new Map();
  const sessionStore = new Map();
  const seenJtis = new Map();

  function pruneStores() {
    const now = Date.now();
    for (const [k, v] of pendingTxStore) {
      if (v.expiresAt <= now || v.used) pendingTxStore.delete(k);
    }
    for (const [k, v] of sessionStore) {
      if (v.expiresAt <= now) sessionStore.delete(k);
    }
    for (const [k, seenAt] of seenJtis) {
      if (now - seenAt > 3600_000) seenJtis.delete(k);
    }
  }

  async function warmUpDiscoveryAndJwks() {
    const delays = [150, 300, 600, 1000, 1500];
    for (const delay of delays) {
      try {
        const meta = await discoveryClient.getMetadata();
        await jwksCache.getKey('__warmup__').catch(() => null);
        // Ensure initial JWKS fetch succeeds
        if (jwksCache.keyMap.size === 0) {
          await jwksCache._refresh();
        }
        return meta;
      } catch {
        await new Promise((r) => setTimeout(r, delay));
      }
    }
    return null;
  }

  async function initiateOidcLogin(res, startedNs) {
    const elapsedMs = () =>
      Number((Number(process.hrtime.bigint() - startedNs) / 1e6).toFixed(2));
    let meta;
    try {
      meta = await discoveryClient.getMetadata();
    } catch (err) {
      return sendJson(res, 503, { error: 'op_unavailable', error_description: err.message });
    }

    pruneStores();
    const txId = crypto.randomBytes(24).toString('base64url');
    const state = crypto.randomBytes(32).toString('base64url');
    const nonce = crypto.randomBytes(32).toString('base64url');
    const codeVerifier = crypto.randomBytes(48).toString('base64url'); // 64 chars [A-Za-z0-9-_]
    const codeChallenge = computePkceS256(codeVerifier);

    pendingTxStore.set(txId, {
      state,
      nonce,
      codeVerifier,
      createdAt: Date.now(),
      expiresAt: Date.now() + 300_000,
      used: false,
    });

    const authUrl = new URL(meta.authorization_endpoint);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', config.clientId);
    authUrl.searchParams.set('redirect_uri', config.redirectUri);
    authUrl.searchParams.set('scope', 'openid profile email');
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('nonce', nonce);
    authUrl.searchParams.set('code_challenge', codeChallenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');

    writeLog({
      event: 'auth_initiated',
      method: 'GET',
      path: '/login',
      status: 302,
      duration_ms: elapsedMs(),
      client_id: config.clientId,
      details: { pkce_method: 'S256' },
    });

    return sendRedirect(res, authUrl.toString(), {
      'Set-Cookie': `${config.txCookieName}=${txId}; HttpOnly; SameSite=Lax; Path=/; Max-Age=300`,
    });
  }

  const server = http.createServer(async (req, res) => {
    const startedNs = process.hrtime.bigint();
    const elapsedMs = () =>
      Number((Number(process.hrtime.bigint() - startedNs) / 1e6).toFixed(2));
    const method = req.method || 'GET';
    let pathname = req.url || '/';

    try {
      let url;
      try {
        url = new URL(req.url || '/', config.baseUrl);
        pathname = url.pathname;
      } catch {
        return sendJson(res, 400, {
          error: 'invalid_request',
          error_description: 'Malformed request URL',
        });
      }
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          component: componentName,
          client_id: config.clientId,
          origin: config.baseUrl,
          security_profile: securityProfile,
        });
      }

      // Benign local redirect endpoint exposed ONLY on RP1 in baseline mode for NC-06 regression proof
      if (isBaseline && config.clientId === 'rp1-portal' && method === 'GET' && pathname === '/out') {
        const nextUrl = url.searchParams.get('next') || `${config.baseUrl}/`;
        writeLog({
          event: 'baseline_open_redirect_out',
          method,
          path: pathname,
          status: 302,
          duration_ms: elapsedMs(),
          details: { next: nextUrl },
        });
        return sendRedirect(res, nextUrl);
      }

      if (method === 'GET' && pathname === '/api/session') {
        pruneStores();
        const cookies = parseCookies(req.headers.cookie);
        const rpSid = cookies[config.sessionCookieName];
        const session = rpSid ? sessionStore.get(rpSid) : null;
        if (!session || session.expiresAt <= Date.now()) {
          return sendJson(res, 401, {
            authenticated: false,
            app: config.client_name,
            client_id: config.clientId,
            cookie_name: config.sessionCookieName,
          });
        }
        return sendJson(res, 200, {
          authenticated: true,
          app: config.client_name,
          client_id: config.clientId,
          cookie_name: config.sessionCookieName,
          sub: session.sub,
          op_sid: session.opSid,
          id_token_header: session.idHeader,
          id_token_claims: session.idClaims,
          claims: session.idClaims,
          userinfo: session.userinfo,
        });
      }

      if (method === 'GET' && pathname === '/') {
        pruneStores();
        const cookies = parseCookies(req.headers.cookie);
        const rpSid = cookies[config.sessionCookieName];
        const session = rpSid ? sessionStore.get(rpSid) : null;
        if (session && session.expiresAt > Date.now()) {
          writeLog({
            event: 'dashboard_served',
            method,
            path: pathname,
            status: 200,
            duration_ms: elapsedMs(),
            sub: session.sub,
            sid: session.opSid,
          });
          return sendHtml(res, 200, renderRpDashboardHtml(config, session));
        }
        if (url.searchParams.get('logged_out') === '1') {
          writeLog({
            event: 'post_logout_view_served',
            method,
            path: pathname,
            status: 200,
            duration_ms: elapsedMs(),
          });
          return sendHtml(res, 200, renderRpPostLogoutHtml(config));
        }
        return initiateOidcLogin(res, startedNs);
      }

      if (method === 'GET' && pathname === '/login') {
        return initiateOidcLogin(res, startedNs);
      }

      if (method === 'GET' && pathname === '/callback') {
        pruneStores();
        const clearTxCookie = `${config.txCookieName}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;
        const errParam = url.searchParams.get('error');
        if (errParam) {
          const errDesc = url.searchParams.get('error_description') || 'Authorization error from OP';
          writeLog({
            event: 'callback_op_error',
            method,
            path: pathname,
            status: 400,
            duration_ms: elapsedMs(),
            error: errParam,
          });
          return sendJson(res, 400, { error: errParam, error_description: errDesc }, { 'Set-Cookie': clearTxCookie });
        }

        const cookies = parseCookies(req.headers.cookie);
        const txId = cookies[config.txCookieName] || '';
        const receivedState = url.searchParams.get('state') || '';
        const code = url.searchParams.get('code') || '';
        const tx = txId ? pendingTxStore.get(txId) : null;

        const stateValid = Boolean(tx && !tx.used && tx.expiresAt > Date.now() && timingSafeEqualStr(receivedState, tx.state));
        if (!stateValid) {
          if (txId) pendingTxStore.delete(txId);
          if (!isBaseline) {
            writeLog({
              event: 'callback_rejected_state',
              method,
              path: pathname,
              status: 403,
              duration_ms: elapsedMs(),
              error: 'invalid_state',
            });
            return sendJson(
              res,
              403,
              {
                error: 'invalid_state',
                error_description: 'Missing, expired, or mismatched OAuth state parameter',
              },
              { 'Set-Cookie': clearTxCookie }
            );
          }
          writeLog({
            event: 'baseline_state_bypass',
            method,
            path: pathname,
            status: 200,
            details: { has_tx: Boolean(tx) },
          });
        }

        if (tx) {
          tx.used = true;
          pendingTxStore.delete(txId);
        }

        if (!code) {
          return sendJson(
            res,
            400,
            { error: 'missing_code', error_description: 'Authorization code is required' },
            { 'Set-Cookie': clearTxCookie }
          );
        }

        let meta;
        try {
          meta = await discoveryClient.getMetadata();
        } catch (err) {
          return sendJson(
            res,
            503,
            { error: 'op_unavailable', error_description: err.message },
            { 'Set-Cookie': clearTxCookie }
          );
        }

        // Back-channel Token Exchange using client_secret_basic + PKCE code_verifier
        const basicCreds = Buffer.from(
          `${encodeURIComponent(config.clientId)}:${encodeURIComponent(config.clientSecret)}`,
          'utf8'
        ).toString('base64');

        const tokenRes = await fetch(meta.token_endpoint, {
          method: 'POST',
          headers: {
            Authorization: `Basic ${basicCreds}`,
            'Content-Type': 'application/x-www-form-urlencoded',
            Accept: 'application/json',
          },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            code,
            redirect_uri: config.redirectUri,
            code_verifier: tx?.codeVerifier || '',
          }).toString(),
          signal: AbortSignal.timeout(5000),
        });

        let tokenJson = {};
        try {
          tokenJson = await tokenRes.json();
        } catch {
          tokenJson = {};
        }

        if (!tokenRes.ok) {
          writeLog({
            event: 'callback_token_exchange_failed',
            method,
            path: pathname,
            status: 401,
            duration_ms: elapsedMs(),
            error: tokenJson.error || 'token_exchange_failed',
            details: { upstream_status: tokenRes.status },
          });
          return sendJson(
            res,
            401,
            {
              error: 'token_exchange_failed',
              upstream_status: tokenRes.status,
              upstream_error: tokenJson.error || null,
            },
            { 'Set-Cookie': clearTxCookie }
          );
        }

        if (typeof tokenJson.id_token !== 'string' || typeof tokenJson.access_token !== 'string') {
          return sendJson(
            res,
            401,
            { error: 'invalid_token_response', error_description: 'Missing id_token or access_token' },
            { 'Set-Cookie': clearTxCookie }
          );
        }

        let verified;
        try {
          verified = await verifyIdToken(tokenJson.id_token, {
            expectedIssuer: config.opIssuer,
            clientId: config.clientId,
            expectedNonce: tx?.nonce || '',
            accessToken: tokenJson.access_token,
            jwksCache,
            securityProfile,
          });
        } catch (err) {
          const errCode = err instanceof TokenVerificationError ? err.code : 'invalid_id_token';
          writeLog({
            event: 'callback_rejected_id_token',
            method,
            path: pathname,
            status: 401,
            duration_ms: elapsedMs(),
            error: errCode,
            details: { message: err.message },
          });
          return sendJson(
            res,
            401,
            { error: errCode, error_description: err.message },
            { 'Set-Cookie': clearTxCookie }
          );
        }

        // Fetch UserInfo and enforce OIDC Core §5.3.2 sub binding
        const uiRes = await fetch(meta.userinfo_endpoint, {
          headers: {
            Authorization: `Bearer ${tokenJson.access_token}`,
            Accept: 'application/json',
          },
          signal: AbortSignal.timeout(5000),
        });
        if (!uiRes.ok) {
          writeLog({
            event: 'callback_userinfo_failed',
            method,
            path: pathname,
            status: 401,
            duration_ms: elapsedMs(),
            error: 'userinfo_failed',
            details: { upstream_status: uiRes.status },
          });
          return sendJson(
            res,
            401,
            { error: 'userinfo_failed', error_description: `UserInfo returned HTTP ${uiRes.status}` },
            { 'Set-Cookie': clearTxCookie }
          );
        }
        const userinfo = await uiRes.json();
        if (userinfo.sub !== verified.payload.sub) {
          writeLog({
            event: 'callback_userinfo_sub_mismatch',
            method,
            path: pathname,
            status: 401,
            duration_ms: elapsedMs(),
            error: 'userinfo_sub_mismatch',
          });
          return sendJson(
            res,
            401,
            { error: 'userinfo_sub_mismatch', error_description: 'UserInfo sub does not match ID Token sub' },
            { 'Set-Cookie': clearTxCookie }
          );
        }

        const rpSid = crypto.randomBytes(32).toString('base64url');
        const accessTokenMasked =
          tokenJson.access_token.length > 16
            ? `${tokenJson.access_token.slice(0, 8)}...${tokenJson.access_token.slice(-6)}`
            : '***';

        sessionStore.set(rpSid, {
          rpSid,
          sub: verified.payload.sub,
          opSid: verified.payload.sid || null,
          idHeader: verified.header,
          idClaims: verified.payload,
          userinfo,
          idToken: tokenJson.id_token,
          accessTokenMasked,
          createdAt: Date.now(),
          expiresAt: verified.payload.exp * 1000,
        });

        writeLog({
          event: 'callback_session_created',
          method,
          path: pathname,
          status: 302,
          duration_ms: elapsedMs(),
          client_id: config.clientId,
          sub: verified.payload.sub,
          sid: verified.payload.sid || null,
          details: { kid: verified.header.kid, at_hash: verified.payload.at_hash || null },
        });

        return sendRedirect(res, `${config.baseUrl}/`, {
          'Set-Cookie': [
            `${config.sessionCookieName}=${rpSid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=3600`,
            clearTxCookie,
          ],
        });
      }

      if (method === 'POST' && pathname === '/backchannel-logout') {
        pruneStores();
        const rawBody = await readBodyText(req, 65536);
        const form = new URLSearchParams(rawBody);
        const logoutToken = form.get('logout_token') || '';
        if (!logoutToken) {
          return sendJson(res, 400, {
            error: 'invalid_request',
            error_description: 'Missing logout_token',
          });
        }

        let verified;
        try {
          verified = await verifyLogoutToken(logoutToken, {
            expectedIssuer: config.opIssuer,
            clientId: config.clientId,
            jwksCache,
            seenJtis,
          });
        } catch (err) {
          const errCode = err instanceof TokenVerificationError ? err.code : 'invalid_logout_token';
          writeLog({
            event: 'backchannel_logout_rejected',
            method,
            path: pathname,
            status: 400,
            duration_ms: elapsedMs(),
            error: errCode,
          });
          return sendJson(res, 400, { error: errCode, error_description: err.message });
        }

        const { payload } = verified;
        seenJtis.set(payload.jti, Date.now());

        let invalidated = 0;
        for (const [sidKey, sess] of sessionStore.entries()) {
          const sidMatches = payload.sid ? sess.opSid === payload.sid : true;
          const subMatches = payload.sub ? sess.sub === payload.sub : true;
          if (sidMatches && subMatches) {
            sessionStore.delete(sidKey);
            invalidated += 1;
          }
        }

        writeLog({
          event: 'backchannel_logout_applied',
          method,
          path: pathname,
          status: 200,
          duration_ms: elapsedMs(),
          sub: payload.sub || null,
          sid: payload.sid || null,
          details: { invalidated_sessions: invalidated, jti: payload.jti },
        });

        return sendJson(res, 200, { ok: true, invalidated_sessions: invalidated });
      }

      if (method === 'GET' && pathname === '/logout') {
        const cookies = parseCookies(req.headers.cookie);
        const rpSid = cookies[config.sessionCookieName];
        const session = rpSid ? sessionStore.get(rpSid) : null;
        const idTokenHint = session?.idToken || '';
        if (rpSid) {
          sessionStore.delete(rpSid);
        }

        const clearSessionCookie = `${config.sessionCookieName}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;
        let meta;
        try {
          meta = await discoveryClient.getMetadata();
        } catch (err) {
          return sendJson(
            res,
            503,
            { error: 'op_unavailable', error_description: err.message },
            { 'Set-Cookie': clearSessionCookie }
          );
        }

        const endSessionUrl = new URL(meta.end_session_endpoint);
        endSessionUrl.searchParams.set('client_id', config.clientId);
        endSessionUrl.searchParams.set('post_logout_redirect_uri', config.postLogoutRedirectUri);
        if (idTokenHint) {
          endSessionUrl.searchParams.set('id_token_hint', idTokenHint);
        }

        writeLog({
          event: 'rp_logout_redirected',
          method,
          path: pathname,
          status: 302,
          duration_ms: elapsedMs(),
          sub: session?.sub || null,
          sid: session?.opSid || null,
        });

        return sendRedirect(res, endSessionUrl.toString(), {
          'Set-Cookie': clearSessionCookie,
        });
      }

      return sendJson(res, 404, { error: 'not_found', error_description: `No route for ${method} ${pathname}` });
    } catch (err) {
      writeLog({
        event: 'rp_internal_error',
        method,
        path: pathname,
        status: err.statusCode || 500,
        duration_ms: elapsedMs(),
        error: err.message,
      });
      return sendJson(res, err.statusCode || 500, {
        error: 'server_error',
        error_description: err.message,
      });
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(config.port, config.host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  writeLog({
    event: 'rp_started',
    method: 'SYSTEM',
    path: '/',
    status: 200,
    client_id: config.clientId,
    details: { base_url: config.baseUrl, op_issuer: config.opIssuer, security_profile: securityProfile },
  });

  // Warm up discovery & JWKS asynchronously without blocking /health
  warmUpDiscoveryAndJwks().catch(() => {});

  const shutdown = () => {
    writeLog({ event: 'rp_stopping', method: 'SYSTEM', path: '/', status: 200, client_id: config.clientId });
    server.closeAllConnections?.();
    server.close(() => process.exit(0));
  };

  return { server, config, discoveryClient, jwksCache, shutdown };
}
