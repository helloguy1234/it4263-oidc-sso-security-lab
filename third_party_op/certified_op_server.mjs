import http from 'node:http';
import crypto from 'node:crypto';
import Provider from 'oidc-provider';

const host = process.env.CERTIFIED_OP_HOST || '127.0.0.4';
const port = Number(process.env.CERTIFIED_OP_PORT || 4004);
const issuer = (process.env.CERTIFIED_OP_ISSUER || `http://${host}:${port}`).replace(/\/+$/, '');

const { privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicExponent: 0x10001,
});
const privateJwk = privateKey.export({ format: 'jwk' });
privateJwk.use = 'sig';
privateJwk.alg = 'RS256';
privateJwk.kid = 'certified-op-rsa-1';

const DEMO_ACCOUNT = {
  accountId: 'hust-sv-20220001',
  profile: {
    sub: 'hust-sv-20220001',
    name: 'Nguyễn Văn An',
    preferred_username: 'sv001',
    student_id: '20220001',
    email: 'an.nv220001@sis.hust.edu.vn',
    email_verified: true,
    role: 'student',
    department: 'SoICT - HUST',
  },
};

const configuration = {
  clients: [
    {
      client_id: 'rp1-portal',
      client_secret: 'rp1-portal-secret-lab-2026',
      client_name: 'Cổng Dịch vụ Sinh viên (RP1)',
      redirect_uris: ['http://127.0.0.2:4001/callback'],
      post_logout_redirect_uris: [
        'http://127.0.0.2:4001/',
        'http://127.0.0.2:4001/?logged_out=1',
        'http://127.0.0.2:4001/logged-out',
      ],
      backchannel_logout_uri: 'http://127.0.0.2:4001/backchannel-logout',
      backchannel_logout_session_required: true,
      response_types: ['code'],
      grant_types: ['authorization_code', 'refresh_token'],
      token_endpoint_auth_method: 'client_secret_basic',
    },
    {
      client_id: 'rp2-docs',
      client_secret: 'rp2-docs-secret-lab-2026',
      client_name: 'Hệ thống Quản lý Tài liệu (RP2)',
      redirect_uris: ['http://127.0.0.3:4002/callback'],
      post_logout_redirect_uris: [
        'http://127.0.0.3:4002/',
        'http://127.0.0.3:4002/?logged_out=1',
        'http://127.0.0.3:4002/logged-out',
      ],
      backchannel_logout_uri: 'http://127.0.0.3:4002/backchannel-logout',
      backchannel_logout_session_required: true,
      response_types: ['code'],
      grant_types: ['authorization_code', 'refresh_token'],
      token_endpoint_auth_method: 'client_secret_basic',
    },
  ],
  jwks: {
    keys: [privateJwk],
  },
  responseTypes: ['code'],
  pkce: {
    required: () => true,
  },
  claims: {
    openid: ['sub'],
    profile: ['name', 'preferred_username', 'student_id', 'role', 'department'],
    email: ['email', 'email_verified'],
  },
  cookies: {
    keys: [crypto.randomBytes(32).toString('hex')],
  },
  features: {
    devInteractions: { enabled: true },
    revocation: { enabled: true },
    backchannelLogout: { enabled: true },
    rpInitiatedLogout: { enabled: true },
  },
  // Allow loopback lab RP backchannel_logout_uri targets (127.0.0.2:4001, 127.0.0.3:4002)
  // without modifying oidc-provider's built-in SSRF dispatcher for external addresses.
  async fetch(url, options) {
    const parsed = new URL(url);
    if (parsed.hostname === '127.0.0.2' || parsed.hostname === '127.0.0.3') {
      const { dispatcher: _ignored, ...rest } = options || {};
      return globalThis.fetch(url, rest);
    }
    return globalThis.fetch(url, options);
  },
  async findAccount(ctx, id) {
    if (id !== 'sv001' && id !== DEMO_ACCOUNT.accountId) {
      return undefined;
    }
    return {
      accountId: id,
      async claims(use, scope) {
        return { ...DEMO_ACCOUNT.profile, sub: id };
      },
    };
  },
  async loadExistingGrant(ctx) {
    const grantId =
      ctx.oidc.result?.consent?.grantId ||
      ctx.oidc.session.grantIdFor(ctx.oidc.client.clientId);
    if (grantId) {
      return ctx.oidc.provider.Grant.find(grantId);
    }
    if (ctx.oidc.session?.accountId) {
      const grant = new ctx.oidc.provider.Grant({
        accountId: ctx.oidc.session.accountId,
        clientId: ctx.oidc.client.clientId,
      });
      grant.addOIDCScope('openid profile email');
      await grant.save();
      return grant;
    }
    return undefined;
  },
};

const oidc = new Provider(issuer, configuration);
const callback = oidc.callback();

const server = http.createServer((req, res) => {
  if (req.method === 'GET' && req.url === '/health') {
    const body = JSON.stringify({
      status: 'ok',
      component: 'certified_op',
      provider: 'panva/node-oidc-provider',
      issuer,
      kid: privateJwk.kid,
    });
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Length': Buffer.byteLength(body, 'utf8'),
    });
    return res.end(body);
  }
  return callback(req, res);
});

server.listen(port, host, () => {
  if (process.env.CONSOLE_LOG === '1') {
    process.stdout.write(`[certified_op] listening on ${issuer}\n`);
  }
});

const shutdown = () => {
  server.closeAllConnections?.();
  server.close(() => process.exit(0));
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
