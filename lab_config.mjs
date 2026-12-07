import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const LAB_DIR = __dirname;
export const EVIDENCE_DIR = path.join(LAB_DIR, 'evidence');

export function getSecurityProfile() {
  const raw = String(process.env.LAB_SECURITY_PROFILE || 'hardened').trim().toLowerCase();
  return raw === 'baseline' ? 'baseline' : 'hardened';
}

export const OP_CONFIG = {
  host: process.env.OP_HOST || '127.0.0.1',
  port: Number(process.env.OP_PORT || 4000),
  issuer: process.env.OP_ISSUER || 'http://127.0.0.1:4000',
  ssoCookieName: 'op_sso_sid',
  ssoSessionTtlMs: 3600 * 1000,   // 60 minutes
  authTxnTtlMs: 300 * 1000,       // 5 minutes
  authCodeTtlMs: 60 * 1000,       // 60 seconds (short-lived, single-use)
  idTokenTtlSec: 300,             // 5 minutes
  accessTokenTtlSec: 900,         // 15 minutes
  refreshTokenTtlSec: 7200,       // 2 hours
  logFile: process.env.LOG_FILE || path.join(EVIDENCE_DIR, 'op_server.log'),
};

export const RP_DEFINITIONS = {
  'rp1-portal': {
    client_id: 'rp1-portal',
    client_secret: 'rp1-portal-secret-lab-2026',
    client_name: 'Cổng Dịch vụ Sinh viên',
    host: '127.0.0.2',
    port: 4001,
    origin: 'http://127.0.0.2:4001',
    redirect_uris: ['http://127.0.0.2:4001/callback'],
    post_logout_redirect_uris: [
      'http://127.0.0.2:4001/',
      'http://127.0.0.2:4001/?logged_out=1',
      'http://127.0.0.2:4001/logged-out',
    ],
    backchannel_logout_uri: 'http://127.0.0.2:4001/backchannel-logout',
    allowed_scopes: ['openid', 'profile', 'email'],
    txCookieName: 'rp1_tx',
    sessionCookieName: 'rp1_sid',
    brandPrimary: '#1B365D',
    brandAccent: '#1F77B4',
    appCode: 'RP1',
    quickModules: [
      'Đăng ký học phần (HK1)',
      'Bảng điểm học tập',
      'Giấy xác nhận sinh viên',
    ],
    peerAppUrl: 'http://127.0.0.3:4002/',
    peerAppLabel: 'Chuyển sang RP2 (Quản lý Tài liệu)',
    defaultLogFile: path.join(EVIDENCE_DIR, 'rp1_server.log'),
  },
  'rp2-docs': {
    client_id: 'rp2-docs',
    client_secret: 'rp2-docs-secret-lab-2026',
    client_name: 'Hệ thống Quản lý Tài liệu',
    host: '127.0.0.3',
    port: 4002,
    origin: 'http://127.0.0.3:4002',
    redirect_uris: ['http://127.0.0.3:4002/callback'],
    post_logout_redirect_uris: [
      'http://127.0.0.3:4002/',
      'http://127.0.0.3:4002/?logged_out=1',
      'http://127.0.0.3:4002/logged-out',
    ],
    backchannel_logout_uri: 'http://127.0.0.3:4002/backchannel-logout',
    allowed_scopes: ['openid', 'profile', 'email'],
    txCookieName: 'rp2_tx',
    sessionCookieName: 'rp2_sid',
    brandPrimary: '#145A32',
    brandAccent: '#2E7D32',
    appCode: 'RP2',
    quickModules: [
      'Giáo trình IT4263 (PDF)',
      'Đặc tả RFC 9700 (BCP 240)',
      'Tài liệu Lab OIDC SSO',
    ],
    peerAppUrl: 'http://127.0.0.2:4001/',
    peerAppLabel: 'Quay lại RP1 (Cổng Sinh viên)',
    defaultLogFile: path.join(EVIDENCE_DIR, 'rp2_server.log'),
  },
};

export const RP_CLIENTS = new Map(
  Object.entries(RP_DEFINITIONS).map(([id, cfg]) => [id, cfg])
);

export const DEMO_USERS = new Map([
  ['sv001', {
    username: 'sv001',
    password: 'AnM@2026!',
    sub: 'hust-sv-20220001',
    student_id: '20220001',
    name: 'Nguyễn Văn An',
    email: 'an.nv220001@sis.hust.edu.vn',
    email_verified: true,
    preferred_username: 'sv001',
    role: 'student',
    department: 'SoICT - HUST',
  }],
]);

export function buildRpRuntimeConfig(clientId) {
  const base = RP_DEFINITIONS[clientId];
  if (!base) {
    throw new Error(`Unknown RP client_id: ${clientId}`);
  }
  const host = process.env.RP_HOST || base.host;
  const port = Number(process.env.RP_PORT || base.port);
  const baseUrl = (process.env.RP_BASE_URL || `http://${host}:${port}`).replace(/\/+$/, '');
  const opIssuer = (process.env.OP_ISSUER || OP_CONFIG.issuer).replace(/\/+$/, '');
  const resolvedClientId = process.env.RP_CLIENT_ID || base.client_id;
  const resolvedSecret = process.env.RP_CLIENT_SECRET || base.client_secret;
  const redirectUri = process.env.RP_REDIRECT_URI || `${baseUrl}/callback`;
  const postLogoutRedirectUri = process.env.RP_POST_LOGOUT_REDIRECT_URI || `${baseUrl}/?logged_out=1`;
  const logFile = process.env.LOG_FILE || base.defaultLogFile;

  return {
    ...base,
    host,
    port,
    baseUrl,
    opIssuer,
    clientId: resolvedClientId,
    clientSecret: resolvedSecret,
    redirectUri,
    postLogoutRedirectUri,
    logFile,
    securityProfile: getSecurityProfile(),
  };
}
