import http from 'node:http';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { OP_CONFIG, RP_CLIENTS, DEMO_USERS, getSecurityProfile } from './lab_config.mjs';
import {
  generateRsaSigningKeys,
  signJwtRs256,
  verifyJwtRs256Signature,
  computeAtHash,
  computePkceS256,
  timingSafeEqualStr,
  parseCookies,
  escapeHtml,
  readBodyText,
  createJsonlLogger,
} from './oidc_crypto.mjs';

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

function appendQueryParams(baseUri, params) {
  const url = new URL(baseUri);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') {
      url.searchParams.set(k, String(v));
    }
  }
  return url.toString();
}

function renderLoginPage({ client, scope, tx, errorMessage = '' }) {
  const errorBlock = errorMessage
    ? `<div class="error-banner" role="alert">${escapeHtml(errorMessage)}</div>`
    : '';
  return `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Cổng Xác thực Tập trung OIDC (OP/IdP)</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
      background: #F4F6F9;
      color: #1E293B;
      line-height: 1.5;
    }
    .topbar {
      background: #0F2942;
      color: #FFFFFF;
      padding: 14px 28px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 3px solid #1F77B4;
    }
    .topbar-title {
      font-size: 16px;
      font-weight: 700;
      letter-spacing: 0.2px;
    }
    .topbar-meta {
      font-size: 13px;
      color: #CBD5E1;
      font-family: 'Consolas', monospace;
    }
    .main-wrap {
      max-width: 540px;
      margin: 34px auto;
      padding: 0 16px;
    }
    .auth-surface {
      background: #FFFFFF;
      border: 1px solid #CBD5E1;
      padding: 26px 30px;
    }
    h1 {
      margin: 0 0 8px 0;
      font-size: 20px;
      color: #0F2942;
    }
    .subtitle {
      margin: 0 0 18px 0;
      font-size: 13.5px;
      color: #475569;
    }
    .rp-context {
      background: #EEF5FC;
      border-left: 4px solid #1F77B4;
      padding: 12px 14px;
      margin-bottom: 18px;
      font-size: 13.5px;
    }
    .rp-context div {
      margin-bottom: 4px;
    }
    .rp-context div:last-child {
      margin-bottom: 0;
    }
    .mono {
      font-family: 'Consolas', monospace;
      font-size: 12.5px;
      color: #0F2942;
    }
    .error-banner {
      background: #FEF2F2;
      border-left: 4px solid #C62828;
      color: #991B1B;
      padding: 10px 14px;
      margin-bottom: 16px;
      font-size: 13.5px;
      font-weight: 600;
    }
    .field {
      margin-bottom: 14px;
    }
    label {
      display: block;
      font-size: 13.5px;
      font-weight: 600;
      margin-bottom: 6px;
      color: #1E293B;
    }
    input[type="text"],
    input[type="password"] {
      width: 100%;
      padding: 10px 12px;
      border: 1px solid #94A3B8;
      font-size: 14px;
      font-family: inherit;
      background: #FFFFFF;
    }
    input[type="text"]:focus,
    input[type="password"]:focus {
      outline: 2px solid #1F77B4;
      border-color: #1F77B4;
    }
    button#login-submit {
      width: 100%;
      padding: 11px 16px;
      background: #1B365D;
      color: #FFFFFF;
      border: none;
      font-size: 14.5px;
      font-weight: 700;
      cursor: pointer;
      margin-top: 6px;
    }
    button#login-submit:hover {
      background: #142847;
    }
    .demo-note {
      margin-top: 18px;
      padding-top: 14px;
      border-top: 1px solid #E2E8F0;
      font-size: 13px;
      color: #475569;
    }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="topbar-title">OpenID Connect Provider (OP / IdP) — IT4263 Lab</div>
    <div class="topbar-meta">Issuer: ${escapeHtml(OP_CONFIG.issuer)}</div>
  </header>
  <main class="main-wrap">
    <section class="auth-surface">
      <h1>Cổng Xác thực Tập trung OIDC (OP/IdP)</h1>
      <p class="subtitle">Xác thực một lần tại nhà cung cấp định danh tập trung (Identity Provider).</p>
      <div class="rp-context">
        <div><strong>Ứng dụng yêu cầu:</strong> ${escapeHtml(client.client_name)} (<span class="mono">${escapeHtml(client.client_id)}</span>)</div>
        <div><strong>Origin đích:</strong> <span class="mono">${escapeHtml(client.origin)}</span></div>
        <div><strong>Phạm vi (Scope):</strong> <span class="mono">${escapeHtml(scope)}</span> · <strong>PKCE:</strong> <span class="mono">S256</span></div>
      </div>
      ${errorBlock}
      <form id="login-form" method="POST" action="/login">
        <input type="hidden" name="tx" value="${escapeHtml(tx)}">
        <div class="field">
          <label for="username">Tên đăng nhập</label>
          <input id="username" name="username" type="text" autocomplete="username" placeholder="Nhập tên đăng nhập" required>
        </div>
        <div class="field">
          <label for="password">Mật khẩu</label>
          <input id="password" name="password" type="password" autocomplete="current-password" placeholder="Nhập mật khẩu" required>
        </div>
        <button id="login-submit" type="submit">Đăng nhập</button>
      </form>
      <div class="demo-note">
        <strong>Tài khoản minh họa:</strong> <span class="mono">sv001</span> / <span class="mono">AnM@2026!</span> (Nguyễn Văn An — SoICT HUST)
      </div>
    </section>
  </main>
</body>
</html>`;
}

function renderOpErrorPage(title, errorCode, description) {
  return `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <title>${escapeHtml(title)}</title>
  <style>
    body { font-family: 'Segoe UI', system-ui, sans-serif; background: #F4F6F9; color: #1E293B; margin: 0; }
    .box { max-width: 620px; margin: 48px auto; background: #FFF; border: 1px solid #CBD5E1; border-top: 4px solid #C62828; padding: 24px 28px; }
    h1 { margin: 0 0 10px; font-size: 20px; color: #991B1B; }
    .code { font-family: 'Consolas', monospace; background: #FEF2F2; padding: 4px 8px; color: #991B1B; display: inline-block; margin-bottom: 10px; }
  </style>
</head>
<body>
  <div class="box">
    <h1>${escapeHtml(title)}</h1>
    <div class="code">${escapeHtml(errorCode)}</div>
    <p>${escapeHtml(description)}</p>
  </div>
</body>
</html>`;
}

function renderOpLogoutPage(backchannelResults) {
  const rows = backchannelResults.length
    ? backchannelResults
        .map(
          (r) =>
            `<tr><td>${escapeHtml(r.client_id)}</td><td class="mono">${escapeHtml(r.uri)}</td><td>HTTP ${escapeHtml(r.status)}</td></tr>`
        )
        .join('')
    : '<tr><td colspan="3">Không có phiên RP tham gia cần thông báo.</td></tr>';

  return `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <title>Đăng xuất Tập trung Thành công (Single Logout)</title>
  <style>
    body { font-family: 'Segoe UI', system-ui, sans-serif; background: #F4F6F9; color: #1E293B; margin: 0; }
    .topbar { background: #0F2942; color: #FFF; padding: 14px 28px; border-bottom: 3px solid #2E7D32; font-weight: 700; }
    .wrap { max-width: 760px; margin: 36px auto; background: #FFF; border: 1px solid #CBD5E1; padding: 24px 28px; }
    h1 { margin: 0 0 8px; font-size: 20px; color: #145A32; }
    table { width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 13.5px; }
    th, td { border: 1px solid #CBD5E1; padding: 8px 10px; text-align: left; }
    th { background: #EEF5FC; }
    .mono { font-family: 'Consolas', monospace; font-size: 12.5px; }
    .actions a { display: inline-block; margin-right: 12px; padding: 9px 14px; background: #1B365D; color: #FFF; text-decoration: none; font-weight: 600; font-size: 13.5px; }
  </style>
</head>
<body>
  <div class="topbar">OpenID Connect Provider (OP / IdP) — Single Logout</div>
  <div class="wrap">
    <h1>Đăng xuất Tập trung Thành công (Single Logout)</h1>
    <p>Phiên SSO tại OP (<span class="mono">op_sso_sid</span>) đã được hủy (<span class="mono">Max-Age=0</span>) và các token liên quan đã bị thu hồi.</p>
    <table>
      <thead><tr><th>Client ID</th><th>Back-Channel Logout URI</th><th>Trạng thái</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
    <div class="actions">
      <a href="http://127.0.0.2:4001/">Truy cập RP1 (Cổng Sinh viên)</a>
      <a href="http://127.0.0.3:4002/">Truy cập RP2 (Quản lý Tài liệu)</a>
    </div>
  </div>
</body>
</html>`;
}

function parseClientAuth(req, formParams) {
  const authHeader = req.headers.authorization || '';
  const hasBasic = authHeader.startsWith('Basic ');
  const bodyClientId = formParams.get('client_id');
  const bodyClientSecret = formParams.get('client_secret');
  const hasBodyCreds = bodyClientId !== null && bodyClientSecret !== null;

  if (hasBasic && hasBodyCreds) {
    return { error: 'invalid_request', status: 400, description: 'Multiple client authentication methods used' };
  }

  let clientId = '';
  let clientSecret = '';
  let usedBasic = false;

  if (hasBasic) {
    usedBasic = true;
    const rawB64 = authHeader.slice(6).trim();
    const decoded = Buffer.from(rawB64, 'base64').toString('utf8');
    const sepIdx = decoded.indexOf(':');
    if (sepIdx <= 0) {
      return { error: 'invalid_client', status: 401, usedBasic, description: 'Malformed Basic credentials' };
    }
    try {
      clientId = decodeURIComponent(decoded.slice(0, sepIdx));
      clientSecret = decodeURIComponent(decoded.slice(sepIdx + 1));
    } catch {
      return { error: 'invalid_client', status: 401, usedBasic, description: 'Invalid percent-encoding in Basic header' };
    }
  } else {
    clientId = bodyClientId || '';
    clientSecret = bodyClientSecret || '';
  }

  const client = RP_CLIENTS.get(clientId);
  if (!client || !timingSafeEqualStr(clientSecret, client.client_secret)) {
    return { error: 'invalid_client', status: 401, usedBasic, description: 'Invalid client credentials' };
  }

  return { client, usedBasic };
}

function filterUserClaimsByScope(user, scopeStr) {
  const scopes = new Set(String(scopeStr || '').split(/\s+/).filter(Boolean));
  const out = { sub: user.sub };
  if (scopes.has('profile')) {
    out.name = user.name;
    out.preferred_username = user.preferred_username;
    out.student_id = user.student_id;
    out.role = user.role;
    out.department = user.department;
  }
  if (scopes.has('email')) {
    out.email = user.email;
    out.email_verified = user.email_verified;
  }
  return out;
}

export async function startOpServer(configOverrides = {}) {
  const cfg = { ...OP_CONFIG, ...configOverrides };
  const securityProfile = cfg.securityProfile || getSecurityProfile();
  const isBaseline = securityProfile === 'baseline';
  const writeLog = createJsonlLogger(cfg.logFile, 'op');
  const signingKey = generateRsaSigningKeys();

  const OP_SESSIONS = new Map();
  const AUTH_TXNS = new Map();
  const AUTH_CODES = new Map();
  const ACCESS_TOKENS = new Map();
  const REFRESH_TOKENS = new Map();

  function pruneExpired() {
    const now = Date.now();
    for (const [k, v] of AUTH_TXNS) {
      if (v.expiresAt <= now || v.consumed) AUTH_TXNS.delete(k);
    }
    for (const [k, v] of AUTH_CODES) {
      if (v.expiresAt <= now - 300_000) AUTH_CODES.delete(k);
    }
    for (const [k, v] of OP_SESSIONS) {
      if (v.expiresAt <= now) OP_SESSIONS.delete(k);
    }
  }

  function revokeTokensByCode(code) {
    for (const rec of ACCESS_TOKENS.values()) {
      if (rec.code === code) rec.revoked = true;
    }
    for (const rec of REFRESH_TOKENS.values()) {
      if (rec.code === code) rec.revoked = true;
    }
  }

  function revokeTokensBySid(sid) {
    if (!sid) return;
    for (const rec of ACCESS_TOKENS.values()) {
      if (rec.sid === sid) rec.revoked = true;
    }
    for (const rec of REFRESH_TOKENS.values()) {
      if (rec.sid === sid) rec.revoked = true;
    }
  }

  function mintTokensForGrant({ client, sub, auth_time, sid, nonce, scope, code }) {
    const user = Array.from(DEMO_USERS.values()).find((u) => u.sub === sub);
    const accessToken = crypto.randomBytes(32).toString('base64url');
    const refreshToken = crypto.randomBytes(32).toString('base64url');
    const atHash = computeAtHash(accessToken);
    const nowSec = Math.floor(Date.now() / 1000);
    const jti = crypto.randomUUID();

    const idHeader = { alg: 'RS256', typ: 'JWT', kid: signingKey.kid };
    const idPayload = {
      iss: cfg.issuer,
      sub,
      aud: client.client_id,
      exp: nowSec + cfg.idTokenTtlSec,
      iat: nowSec,
      auth_time,
      nonce,
      at_hash: atHash,
      sid,
      jti,
      name: user?.name,
      email: user?.email,
      preferred_username: user?.preferred_username,
      student_id: user?.student_id,
    };
    const idToken = signJwtRs256(idHeader, idPayload, signingKey.privateKey);

    ACCESS_TOKENS.set(accessToken, {
      token: accessToken,
      client_id: client.client_id,
      sub,
      sid,
      scope,
      code,
      revoked: false,
      expiresAt: Date.now() + cfg.accessTokenTtlSec * 1000,
    });
    REFRESH_TOKENS.set(refreshToken, {
      token: refreshToken,
      accessToken,
      client_id: client.client_id,
      sub,
      sid,
      auth_time,
      scope,
      code,
      revoked: false,
      expiresAt: Date.now() + cfg.refreshTokenTtlSec * 1000,
    });

    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: cfg.accessTokenTtlSec,
      refresh_token: refreshToken,
      id_token: idToken,
      scope,
      at_hash: atHash,
      jti,
    };
  }

  function issueCodeForSession({ client_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, sub, auth_time, sid }) {
    const code = crypto.randomBytes(24).toString('base64url');
    AUTH_CODES.set(code, {
      code,
      client_id,
      redirect_uri,
      scope,
      state,
      nonce,
      code_challenge,
      code_challenge_method,
      sub,
      auth_time,
      sid,
      used: false,
      createdAt: Date.now(),
      expiresAt: Date.now() + cfg.authCodeTtlMs,
    });
    return code;
  }

  const server = http.createServer(async (req, res) => {
    const startedNs = process.hrtime.bigint();
    const method = req.method || 'GET';
    let pathname = req.url || '/';

    const elapsedMs = () =>
      Number((Number(process.hrtime.bigint() - startedNs) / 1e6).toFixed(2));

    try {
      let url;
      try {
        url = new URL(req.url || '/', cfg.issuer);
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
          component: 'op',
          issuer: cfg.issuer,
          kid: signingKey.kid,
          security_profile: securityProfile,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/openid-configuration') {
        const discovery = {
          issuer: cfg.issuer,
          authorization_endpoint: `${cfg.issuer}/authorize`,
          token_endpoint: `${cfg.issuer}/token`,
          userinfo_endpoint: `${cfg.issuer}/userinfo`,
          jwks_uri: `${cfg.issuer}/jwks`,
          revocation_endpoint: `${cfg.issuer}/revoke`,
          end_session_endpoint: `${cfg.issuer}/logout`,
          response_types_supported: ['code'],
          subject_types_supported: ['public'],
          id_token_signing_alg_values_supported: ['RS256'],
          scopes_supported: ['openid', 'profile', 'email'],
          token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
          revocation_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
          code_challenge_methods_supported: ['S256'],
          grant_types_supported: ['authorization_code', 'refresh_token'],
          claims_supported: [
            'iss', 'sub', 'aud', 'exp', 'iat', 'auth_time', 'nonce',
            'at_hash', 'sid', 'jti', 'name', 'email', 'email_verified',
            'preferred_username', 'student_id', 'role', 'department',
          ],
          backchannel_logout_supported: true,
          backchannel_logout_session_supported: true,
          frontchannel_logout_supported: false,
        };
        writeLog({
          event: 'discovery_served',
          method,
          path: pathname,
          status: 200,
          duration_ms: elapsedMs(),
        });
        return sendJson(res, 200, discovery, { 'Cache-Control': 'public, max-age=300' });
      }

      if (method === 'GET' && pathname === '/jwks') {
        writeLog({
          event: 'jwks_served',
          method,
          path: pathname,
          status: 200,
          duration_ms: elapsedMs(),
          details: { kid: signingKey.kid },
        });
        return sendJson(res, 200, { keys: [signingKey.publicJwk] }, { 'Cache-Control': 'public, max-age=300' });
      }

      if (method === 'GET' && pathname === '/authorize') {
        pruneExpired();
        const clientId = url.searchParams.get('client_id') || '';
        const redirectUri = url.searchParams.get('redirect_uri') || '';
        const responseType = url.searchParams.get('response_type') || '';
        const scope = (url.searchParams.get('scope') || '').trim();
        const state = url.searchParams.get('state') || '';
        const nonce = url.searchParams.get('nonce') || '';
        const codeChallenge = url.searchParams.get('code_challenge') || '';
        const codeChallengeMethod = url.searchParams.get('code_challenge_method') || '';
        const prompt = url.searchParams.get('prompt') || '';

        const accept = req.headers.accept || '';
        const wantsJson = accept.includes('application/json');

        // Phase 1: Client & exact redirect_uri binding (NEVER redirect on failure)
        const client = RP_CLIENTS.get(clientId);
        if (!client) {
          writeLog({
            event: 'authorize_rejected_client',
            method,
            path: pathname,
            status: 400,
            duration_ms: elapsedMs(),
            client_id: clientId || null,
            error: 'unauthorized_client',
          });
          if (wantsJson) {
            return sendJson(res, 400, {
              error: 'unauthorized_client',
              error_description: 'Unknown client_id',
            });
          }
          return sendHtml(
            res,
            400,
            renderOpErrorPage('Lỗi yêu cầu OAuth/OIDC', 'unauthorized_client', 'client_id không hợp lệ hoặc chưa được đăng ký.')
          );
        }

        let redirectOk = Boolean(redirectUri && client.redirect_uris.includes(redirectUri));
        if (!redirectOk && isBaseline && redirectUri) {
          try {
            const parsedRedir = new URL(redirectUri);
            if (parsedRedir.protocol === 'http:' || parsedRedir.protocol === 'https:') {
              redirectOk = true;
              const isPrefix = client.redirect_uris.some((u) => redirectUri.startsWith(u));
              writeLog({
                event: 'baseline_redirect_uri_accepted',
                method,
                path: pathname,
                status: 200,
                client_id: client.client_id,
                details: {
                  attempted_redirect_uri: redirectUri,
                  match_mode: isPrefix ? 'prefix_match' : 'unvalidated_redirect_uri',
                },
              });
            }
          } catch {
            redirectOk = false;
          }
        }

        if (!redirectOk) {
          writeLog({
            event: 'authorize_rejected_redirect_uri',
            method,
            path: pathname,
            status: 400,
            duration_ms: elapsedMs(),
            client_id: client.client_id,
            error: 'invalid_request',
            details: { attempted_redirect_uri: redirectUri },
          });
          if (wantsJson) {
            return sendJson(res, 400, {
              error: 'invalid_request',
              error_description: 'Unregistered or missing redirect_uri',
            });
          }
          return sendHtml(
            res,
            400,
            renderOpErrorPage('Từ chối Redirect URI (invalid_request)', 'invalid_request', 'redirect_uri không khớp chính xác với cấu hình đã đăng ký tại OP.')
          );
        }

        // Phase 2: Protocol parameters
        const failRedirect = (errCode, errDesc) => {
          writeLog({
            event: 'authorize_param_error',
            method,
            path: pathname,
            status: 302,
            duration_ms: elapsedMs(),
            client_id: client.client_id,
            error: errCode,
          });
          return sendRedirect(
            res,
            appendQueryParams(redirectUri, {
              error: errCode,
              error_description: errDesc,
              state,
            })
          );
        };

        const allowedResponseTypes = isBaseline ? ['code', 'token'] : ['code'];
        if (!allowedResponseTypes.includes(responseType)) {
          writeLog({
            event: 'authorize_rejected_response_type',
            method,
            path: pathname,
            status: 400,
            duration_ms: elapsedMs(),
            client_id: client.client_id,
            error: 'unsupported_response_type',
            details: { response_type: responseType },
          });
          if (wantsJson) {
            return sendJson(res, 400, {
              error: 'unsupported_response_type',
              error_description: 'Only response_type=code is supported (RFC 9700 §2.1.2)',
            });
          }
          return sendHtml(
            res,
            400,
            renderOpErrorPage(
              'Từ chối response_type không an toàn (unsupported_response_type)',
              'unsupported_response_type',
              'Chỉ hỗ trợ Authorization Code Flow (response_type=code) kèm PKCE S256 theo RFC 9700 §2.1.2.'
            )
          );
        }
        const scopes = scope.split(/\s+/).filter(Boolean);
        if (!scopes.includes('openid') || scopes.some((s) => !client.allowed_scopes.includes(s))) {
          return failRedirect('invalid_scope', 'Scope must include openid and only allowed scopes');
        }
        if (!isBaseline && !state) {
          return failRedirect('invalid_request', 'Missing state');
        }
        if (!isBaseline && !nonce) {
          return failRedirect('invalid_request', 'Missing nonce');
        }
        if (!isBaseline && (!codeChallenge || codeChallengeMethod !== 'S256' || !/^[A-Za-z0-9\-_]{43}$/.test(codeChallenge))) {
          return failRedirect('invalid_request', 'PKCE S256 code_challenge is required and must be 43 base64url characters');
        }

        // Phase 3: OP SSO session inspection
        const cookies = parseCookies(req.headers.cookie);
        const opSsoSid = cookies[cfg.ssoCookieName];
        const sso = opSsoSid ? OP_SESSIONS.get(opSsoSid) : null;
        const ssoValid = Boolean(sso && !sso.revoked && sso.expiresAt > Date.now());

        if (ssoValid && prompt !== 'login') {
          sso.participatingClients.add(client.client_id);
          if (isBaseline && responseType === 'token') {
            const accessToken = crypto.randomBytes(32).toString('base64url');
            ACCESS_TOKENS.set(accessToken, {
              token: accessToken,
              client_id: client.client_id,
              sub: sso.sub,
              sid: sso.sid,
              scope: scopes.join(' '),
              code: null,
              revoked: false,
              expiresAt: Date.now() + cfg.accessTokenTtlSec * 1000,
            });
            const fragParams = new URLSearchParams({
              access_token: accessToken,
              token_type: 'Bearer',
              expires_in: String(cfg.accessTokenTtlSec),
              ...(state ? { state } : {}),
            }).toString();
            const baseLoc = redirectUri.split('#')[0];
            return sendRedirect(res, `${baseLoc}#${fragParams}`);
          }
          const code = issueCodeForSession({
            client_id: client.client_id,
            redirect_uri: redirectUri,
            scope: scopes.join(' '),
            state,
            nonce,
            code_challenge: codeChallenge,
            code_challenge_method: codeChallengeMethod,
            sub: sso.sub,
            auth_time: sso.auth_time,
            sid: sso.sid,
          });
          writeLog({
            event: 'authorize_silent_sso',
            method,
            path: pathname,
            status: 302,
            duration_ms: elapsedMs(),
            client_id: client.client_id,
            sub: sso.sub,
            sid: sso.sid,
            details: { code_prefix: `${code.slice(0, 8)}...`, silent_sso: true },
          });
          return sendRedirect(res, appendQueryParams(redirectUri, { code, state }));
        }

        if (prompt === 'none') {
          return failRedirect('login_required', 'End-User authentication is required');
        }

        const tx = crypto.randomBytes(24).toString('base64url');
        AUTH_TXNS.set(tx, {
          tx,
          client_id: client.client_id,
          redirect_uri: redirectUri,
          response_type: responseType,
          scope: scopes.join(' '),
          state,
          nonce,
          code_challenge: codeChallenge,
          code_challenge_method: codeChallengeMethod,
          consumed: false,
          createdAt: Date.now(),
          expiresAt: Date.now() + cfg.authTxnTtlMs,
        });

        writeLog({
          event: 'authorize_login_prompt',
          method,
          path: pathname,
          status: 200,
          duration_ms: elapsedMs(),
          client_id: client.client_id,
        });
        return sendHtml(res, 200, renderLoginPage({ client, scope: scopes.join(' '), tx }));
      }

      if (method === 'POST' && pathname === '/login') {
        const rawBody = await readBodyText(req, 16384);
        const form = new URLSearchParams(rawBody);
        const tx = form.get('tx') || '';
        const username = (form.get('username') || '').trim();
        const password = form.get('password') || '';

        const txn = tx ? AUTH_TXNS.get(tx) : null;
        if (!txn || txn.consumed || txn.expiresAt <= Date.now()) {
          writeLog({
            event: 'login_invalid_tx',
            method,
            path: pathname,
            status: 400,
            duration_ms: elapsedMs(),
            error: 'invalid_transaction',
          });
          return sendHtml(
            res,
            400,
            renderOpErrorPage('Phiên giao dịch không hợp lệ', 'invalid_request', 'Phiên giao dịch xác thực không hợp lệ hoặc đã hết hạn.')
          );
        }

        const client = RP_CLIENTS.get(txn.client_id);
        const user = DEMO_USERS.get(username);
        if (!user || !timingSafeEqualStr(password, user.password)) {
          writeLog({
            event: 'login_failed',
            method,
            path: pathname,
            status: 401,
            duration_ms: elapsedMs(),
            client_id: txn.client_id,
            error: 'invalid_credentials',
            details: { username_attempted: username },
          });
          return sendHtml(
            res,
            401,
            renderLoginPage({
              client,
              scope: txn.scope,
              tx,
              errorMessage: 'Sai tên đăng nhập hoặc mật khẩu.',
            })
          );
        }

        txn.consumed = true;
        AUTH_TXNS.delete(tx);

        const opSsoSid = crypto.randomBytes(32).toString('base64url');
        const sid = crypto.randomUUID();
        const authTime = Math.floor(Date.now() / 1000);
        OP_SESSIONS.set(opSsoSid, {
          opSsoSid,
          sid,
          sub: user.sub,
          username: user.username,
          auth_time: authTime,
          createdAt: Date.now(),
          expiresAt: Date.now() + cfg.ssoSessionTtlMs,
          revoked: false,
          participatingClients: new Set([txn.client_id]),
        });

        const maxAgeSec = Math.floor(cfg.ssoSessionTtlMs / 1000);
        if (isBaseline && txn.response_type === 'token') {
          const accessToken = crypto.randomBytes(32).toString('base64url');
          ACCESS_TOKENS.set(accessToken, {
            token: accessToken,
            client_id: txn.client_id,
            sub: user.sub,
            sid,
            scope: txn.scope,
            code: null,
            revoked: false,
            expiresAt: Date.now() + cfg.accessTokenTtlSec * 1000,
          });
          const fragParams = new URLSearchParams({
            access_token: accessToken,
            token_type: 'Bearer',
            expires_in: String(cfg.accessTokenTtlSec),
            ...(txn.state ? { state: txn.state } : {}),
          }).toString();
          const baseLoc = txn.redirect_uri.split('#')[0];
          writeLog({
            event: 'baseline_implicit_token_issued',
            method,
            path: pathname,
            status: 302,
            duration_ms: elapsedMs(),
            client_id: txn.client_id,
            sub: user.sub,
            sid,
          });
          return sendRedirect(res, `${baseLoc}#${fragParams}`, {
            'Set-Cookie': `${cfg.ssoCookieName}=${opSsoSid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAgeSec}`,
          });
        }

        const code = issueCodeForSession({
          client_id: txn.client_id,
          redirect_uri: txn.redirect_uri,
          scope: txn.scope,
          state: txn.state,
          nonce: txn.nonce,
          code_challenge: txn.code_challenge,
          code_challenge_method: txn.code_challenge_method,
          sub: user.sub,
          auth_time: authTime,
          sid,
        });

        writeLog({
          event: 'login_success_code_issued',
          method,
          path: pathname,
          status: 302,
          duration_ms: elapsedMs(),
          client_id: txn.client_id,
          sub: user.sub,
          sid,
          details: { code_prefix: `${code.slice(0, 8)}...` },
        });

        return sendRedirect(
          res,
          appendQueryParams(txn.redirect_uri, { code, state: txn.state }),
          {
            'Set-Cookie': `${cfg.ssoCookieName}=${opSsoSid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAgeSec}`,
          }
        );
      }

      if (method === 'POST' && pathname === '/token') {
        const rawBody = await readBodyText(req, 32768);
        const form = new URLSearchParams(rawBody);
        const authResult = parseClientAuth(req, form);

        if (authResult.error) {
          writeLog({
            event: 'token_client_auth_failed',
            method,
            path: pathname,
            status: authResult.status,
            duration_ms: elapsedMs(),
            error: authResult.error,
          });
          const headers =
            authResult.status === 401 && authResult.usedBasic
              ? { 'WWW-Authenticate': 'Basic realm="oidc-op"' }
              : {};
          return sendJson(
            res,
            authResult.status,
            { error: authResult.error, error_description: authResult.description },
            headers
          );
        }

        const { client } = authResult;
        const grantType = form.get('grant_type') || '';

        if (grantType === 'refresh_token') {
          const rtVal = form.get('refresh_token') || '';
          const rt = rtVal ? REFRESH_TOKENS.get(rtVal) : null;
          if (!rt || rt.revoked || rt.expiresAt <= Date.now() || rt.client_id !== client.client_id) {
            writeLog({
              event: 'token_refresh_rejected',
              method,
              path: pathname,
              status: 400,
              duration_ms: elapsedMs(),
              client_id: client.client_id,
              error: 'invalid_grant',
            });
            return sendJson(res, 400, {
              error: 'invalid_grant',
              error_description: 'Invalid or revoked refresh_token',
            });
          }
          rt.revoked = true;
          if (rt.accessToken && ACCESS_TOKENS.has(rt.accessToken)) {
            ACCESS_TOKENS.get(rt.accessToken).revoked = true;
          }
          const minted = mintTokensForGrant({
            client,
            sub: rt.sub,
            auth_time: rt.auth_time,
            sid: rt.sid,
            nonce: undefined,
            scope: rt.scope,
            code: rt.code,
          });
          writeLog({
            event: 'token_refreshed',
            method,
            path: pathname,
            status: 200,
            duration_ms: elapsedMs(),
            client_id: client.client_id,
            sub: rt.sub,
            sid: rt.sid,
          });
          return sendJson(res, 200, {
            access_token: minted.access_token,
            token_type: minted.token_type,
            expires_in: minted.expires_in,
            refresh_token: minted.refresh_token,
            id_token: minted.id_token,
            scope: minted.scope,
          });
        }

        if (grantType !== 'authorization_code') {
          writeLog({
            event: 'token_unsupported_grant',
            method,
            path: pathname,
            status: 400,
            duration_ms: elapsedMs(),
            client_id: client.client_id,
            error: 'unsupported_grant_type',
          });
          return sendJson(res, 400, {
            error: 'unsupported_grant_type',
            error_description: 'Only authorization_code and refresh_token are supported',
          });
        }

        const code = form.get('code') || '';
        const redirectUri = form.get('redirect_uri') || '';
        const codeVerifier = form.get('code_verifier') || '';

        const authCode = code ? AUTH_CODES.get(code) : null;
        if (!authCode) {
          writeLog({
            event: 'token_invalid_code',
            method,
            path: pathname,
            status: 400,
            duration_ms: elapsedMs(),
            client_id: client.client_id,
            error: 'invalid_grant',
          });
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'Invalid authorization code',
          });
        }

        if (!isBaseline && authCode.used) {
          revokeTokensByCode(code);
          writeLog({
            event: 'token_code_replay_rejected',
            method,
            path: pathname,
            status: 400,
            duration_ms: elapsedMs(),
            client_id: client.client_id,
            sub: authCode.sub,
            sid: authCode.sid,
            error: 'invalid_grant',
            details: { code_prefix: `${code.slice(0, 8)}...` },
          });
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'Authorization code already used',
          });
        }

        // Consume single-use code immediately (hardened)
        if (!isBaseline) {
          authCode.used = true;
        }

        if (authCode.expiresAt <= Date.now()) {
          writeLog({
            event: 'token_code_expired',
            method,
            path: pathname,
            status: 400,
            duration_ms: elapsedMs(),
            client_id: client.client_id,
            error: 'invalid_grant',
          });
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'Authorization code expired',
          });
        }

        if (authCode.client_id !== client.client_id) {
          writeLog({
            event: 'token_client_mismatch',
            method,
            path: pathname,
            status: 400,
            duration_ms: elapsedMs(),
            client_id: client.client_id,
            error: 'invalid_grant',
          });
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'Code was not issued to this client',
          });
        }

        if (!isBaseline && (!redirectUri || redirectUri !== authCode.redirect_uri)) {
          writeLog({
            event: 'token_redirect_uri_mismatch',
            method,
            path: pathname,
            status: 400,
            duration_ms: elapsedMs(),
            client_id: client.client_id,
            error: 'invalid_grant',
          });
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'redirect_uri mismatch',
          });
        }

        if (
          !isBaseline &&
          (
            !codeVerifier ||
            !/^[A-Za-z0-9\-._~]{43,128}$/.test(codeVerifier) ||
            !timingSafeEqualStr(computePkceS256(codeVerifier), authCode.code_challenge)
          )
        ) {
          writeLog({
            event: 'token_pkce_failed',
            method,
            path: pathname,
            status: 400,
            duration_ms: elapsedMs(),
            client_id: client.client_id,
            sub: authCode.sub,
            sid: authCode.sid,
            error: 'invalid_grant',
          });
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'PKCE code_verifier mismatch or invalid RFC 7636 format',
          });
        }

        const minted = mintTokensForGrant({
          client,
          sub: authCode.sub,
          auth_time: authCode.auth_time,
          sid: authCode.sid,
          nonce: authCode.nonce,
          scope: authCode.scope,
          code,
        });

        writeLog({
          event: 'token_issued',
          method,
          path: pathname,
          status: 200,
          duration_ms: elapsedMs(),
          client_id: client.client_id,
          sub: authCode.sub,
          sid: authCode.sid,
          details: {
            grant_type: 'authorization_code',
            pkce_verified: true,
            at_hash: minted.at_hash,
            kid: signingKey.kid,
            jti: minted.jti,
          },
        });

        return sendJson(res, 200, {
          access_token: minted.access_token,
          token_type: minted.token_type,
          expires_in: minted.expires_in,
          refresh_token: minted.refresh_token,
          id_token: minted.id_token,
          scope: minted.scope,
        });
      }

      if ((method === 'GET' || method === 'POST') && pathname === '/userinfo') {
        const authHeader = req.headers.authorization || '';
        const match = authHeader.match(/^Bearer\s+(.+)$/i);
        if (!match) {
          writeLog({
            event: 'userinfo_missing_token',
            method,
            path: pathname,
            status: 401,
            duration_ms: elapsedMs(),
            error: 'invalid_token',
          });
          return sendJson(
            res,
            401,
            { error: 'invalid_token', error_description: 'Missing Bearer token' },
            { 'WWW-Authenticate': 'Bearer error="invalid_token"' }
          );
        }
        const bearerToken = match[1].trim();
        const rec = ACCESS_TOKENS.get(bearerToken);
        if (!rec || rec.revoked || rec.expiresAt <= Date.now()) {
          writeLog({
            event: 'userinfo_rejected',
            method,
            path: pathname,
            status: 401,
            duration_ms: elapsedMs(),
            client_id: rec?.client_id || null,
            error: 'invalid_token',
            details: { revoked: Boolean(rec?.revoked) },
          });
          return sendJson(
            res,
            401,
            { error: 'invalid_token', error_description: 'Token is invalid, expired, or revoked' },
            { 'WWW-Authenticate': 'Bearer error="invalid_token"' }
          );
        }

        const user = Array.from(DEMO_USERS.values()).find((u) => u.sub === rec.sub);
        if (!user) {
          return sendJson(
            res,
            401,
            { error: 'invalid_token', error_description: 'Subject not found' },
            { 'WWW-Authenticate': 'Bearer error="invalid_token"' }
          );
        }

        const claims = filterUserClaimsByScope(user, rec.scope);
        writeLog({
          event: 'userinfo_served',
          method,
          path: pathname,
          status: 200,
          duration_ms: elapsedMs(),
          client_id: rec.client_id,
          sub: rec.sub,
          sid: rec.sid,
        });
        return sendJson(res, 200, claims);
      }

      if (method === 'POST' && pathname === '/revoke') {
        const rawBody = await readBodyText(req, 16384);
        const form = new URLSearchParams(rawBody);
        const authResult = parseClientAuth(req, form);
        if (authResult.error) {
          writeLog({
            event: 'revoke_client_auth_failed',
            method,
            path: pathname,
            status: authResult.status,
            duration_ms: elapsedMs(),
            error: authResult.error,
          });
          const headers =
            authResult.status === 401 && authResult.usedBasic
              ? { 'WWW-Authenticate': 'Basic realm="oidc-op"' }
              : {};
          return sendJson(
            res,
            authResult.status,
            { error: authResult.error, error_description: authResult.description },
            headers
          );
        }

        const { client } = authResult;
        const token = form.get('token') || '';
        const hint = form.get('token_type_hint') || '';
        if (!token) {
          return sendJson(res, 400, {
            error: 'invalid_request',
            error_description: 'Missing token parameter',
          });
        }

        let revokedType = null;
        const tryRevokeAccess = () => {
          const rec = ACCESS_TOKENS.get(token);
          if (rec && rec.client_id === client.client_id) {
            rec.revoked = true;
            revokedType = 'access_token';
            return true;
          }
          return false;
        };
        const tryRevokeRefresh = () => {
          const rec = REFRESH_TOKENS.get(token);
          if (rec && rec.client_id === client.client_id) {
            rec.revoked = true;
            if (rec.accessToken && ACCESS_TOKENS.has(rec.accessToken)) {
              ACCESS_TOKENS.get(rec.accessToken).revoked = true;
            }
            revokedType = 'refresh_token';
            return true;
          }
          return false;
        };

        if (hint === 'refresh_token') {
          if (!tryRevokeRefresh()) tryRevokeAccess();
        } else {
          if (!tryRevokeAccess()) tryRevokeRefresh();
        }

        writeLog({
          event: 'token_revoked',
          method,
          path: pathname,
          status: 200,
          duration_ms: elapsedMs(),
          client_id: client.client_id,
          details: { revoked_type: revokedType || 'unknown_or_already_invalid' },
        });
        return sendJson(res, 200, { revoked: true });
      }

      if (method === 'GET' && pathname === '/logout') {
        const idTokenHint = url.searchParams.get('id_token_hint') || '';
        const postLogoutRedirectUri = url.searchParams.get('post_logout_redirect_uri') || '';
        const state = url.searchParams.get('state') || '';
        const paramClientId = url.searchParams.get('client_id') || '';

        const cookies = parseCookies(req.headers.cookie);
        const opSsoSid = cookies[cfg.ssoCookieName];
        const sso = opSsoSid ? OP_SESSIONS.get(opSsoSid) : null;

        let hintPayload = null;
        if (idTokenHint) {
          try {
            const check = verifyJwtRs256Signature(idTokenHint, signingKey.publicKey);
            if (check.valid && check.decoded.payload.iss === cfg.issuer) {
              hintPayload = check.decoded.payload;
            }
          } catch {
            hintPayload = null;
          }
        }

        const targetSid = sso?.sid || hintPayload?.sid || null;
        const targetSub = sso?.sub || hintPayload?.sub || null;
        const targets = new Set(sso?.participatingClients || []);
        if (hintPayload?.aud && typeof hintPayload.aud === 'string' && RP_CLIENTS.has(hintPayload.aud)) {
          targets.add(hintPayload.aud);
        }
        if (paramClientId && RP_CLIENTS.has(paramClientId)) {
          targets.add(paramClientId);
        }

        if (sso) {
          sso.revoked = true;
          OP_SESSIONS.delete(opSsoSid);
        }
        if (targetSid) {
          revokeTokensBySid(targetSid);
        }

        const backchannelResults = [];
        for (const rpClientId of targets) {
          const rp = RP_CLIENTS.get(rpClientId);
          if (!rp?.backchannel_logout_uri) continue;
          const nowSec = Math.floor(Date.now() / 1000);
          const logoutJwt = signJwtRs256(
            { alg: 'RS256', typ: 'logout+jwt', kid: signingKey.kid },
            {
              iss: cfg.issuer,
              ...(targetSub ? { sub: targetSub } : {}),
              aud: rp.client_id,
              iat: nowSec,
              jti: crypto.randomUUID(),
              ...(targetSid ? { sid: targetSid } : {}),
              events: {
                'http://schemas.openid.net/event/backchannel-logout': {},
              },
            },
            signingKey.privateKey
          );

          let bcStatus = 0;
          try {
            const bcRes = await fetch(rp.backchannel_logout_uri, {
              method: 'POST',
              headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
              body: new URLSearchParams({ logout_token: logoutJwt }).toString(),
              signal: AbortSignal.timeout(3000),
            });
            bcStatus = bcRes.status;
          } catch (err) {
            bcStatus = 502;
            writeLog({
              event: 'backchannel_logout_error',
              method,
              path: pathname,
              status: 502,
              client_id: rp.client_id,
              error: err.message,
            });
          }

          backchannelResults.push({
            client_id: rp.client_id,
            uri: rp.backchannel_logout_uri,
            status: bcStatus,
          });
          writeLog({
            event: 'backchannel_logout_sent',
            method: 'POST',
            path: rp.backchannel_logout_uri,
            status: bcStatus,
            client_id: rp.client_id,
            sub: targetSub,
            sid: targetSid,
          });
        }

        const clearCookie = `${cfg.ssoCookieName}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;

        // Validate post_logout_redirect_uri strictly against registered clients
        let redirectValid = false;
        if (postLogoutRedirectUri) {
          const candidateClients = [];
          if (paramClientId && RP_CLIENTS.has(paramClientId)) {
            candidateClients.push(RP_CLIENTS.get(paramClientId));
          } else if (hintPayload?.aud && RP_CLIENTS.has(hintPayload.aud)) {
            candidateClients.push(RP_CLIENTS.get(hintPayload.aud));
          } else {
            for (const cid of targets) {
              if (RP_CLIENTS.has(cid)) candidateClients.push(RP_CLIENTS.get(cid));
            }
          }
          redirectValid = candidateClients.some((c) =>
            c.post_logout_redirect_uris.includes(postLogoutRedirectUri)
          );
        }

        writeLog({
          event: 'logout_completed',
          method,
          path: pathname,
          status: redirectValid ? 302 : 200,
          duration_ms: elapsedMs(),
          sub: targetSub,
          sid: targetSid,
          details: {
            notified_clients: Array.from(targets),
            backchannel_results: backchannelResults,
            redirected: redirectValid,
          },
        });

        if (redirectValid) {
          const finalLocation = state
            ? appendQueryParams(postLogoutRedirectUri, { state })
            : postLogoutRedirectUri;
          return sendRedirect(res, finalLocation, { 'Set-Cookie': clearCookie });
        }

        return sendHtml(res, 200, renderOpLogoutPage(backchannelResults), {
          'Set-Cookie': clearCookie,
        });
      }

      return sendJson(res, 404, { error: 'not_found', error_description: `No route for ${method} ${pathname}` });
    } catch (err) {
      writeLog({
        event: 'op_internal_error',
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
    server.listen(cfg.port, cfg.host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  writeLog({
    event: 'op_started',
    method: 'SYSTEM',
    path: '/',
    status: 200,
    details: { issuer: cfg.issuer, kid: signingKey.kid, security_profile: securityProfile },
  });

  const shutdown = () => {
    writeLog({ event: 'op_stopping', method: 'SYSTEM', path: '/', status: 200 });
    server.closeAllConnections?.();
    server.close(() => process.exit(0));
  };

  return { server, cfg, signingKey, shutdown };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  startOpServer()
    .then(({ shutdown }) => {
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
    })
    .catch((err) => {
      console.error('[op_server] Fatal startup error:', err);
      process.exit(1);
    });
}
