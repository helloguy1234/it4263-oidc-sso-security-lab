# IT4263 — Multi-Application OIDC Single Sign-On (SSO) Security Lab

Phòng thực nghiệm mô phỏng, kiểm chứng bảo mật và đối chiếu chuẩn **OpenID Connect (OIDC 1.0) / OAuth 2.0 (RFC 6749, RFC 7636, RFC 7009, RFC 8725, RFC 9700 / BCP 240)** đa ứng dụng trên loopback cô lập origin, phục vụ Chương 5 tiểu luận học phần **IT4263 — An ninh mạng**.

## Thông tin Nhóm thực hiện

- **Đơn vị:** Đại học Bách khoa Hà Nội (HUST) — Trường Công nghệ Thông tin và Truyền thông (SoICT)
- **Học phần:** IT4263 — An ninh mạng
- **Giảng viên hướng dẫn:** Nguyễn Linh Giang
- **Nhóm thực hiện:** Nhóm 15
  - Phạm Lê Trường Sơn — `20235420`
  - Nguyễn Hoài Nam — `20235386`
  - Đinh Đức Mạnh — `20235371`
  - Trần Hoàng Dương — `20235312`

> **Lưu ý phạm vi:** Toàn bộ kiểm thử chạy cục bộ trên các địa chỉ loopback (`127.0.0.1:4000`, `127.0.0.2:4001`, `127.0.0.3:4002`, `127.0.0.4:4004`) phục vụ mục đích học tập và kiểm chứng tuân thủ chuẩn phòng thủ (RFC 9700 / OIDC Core / RFC 8725). Không gửi lưu lượng ra dịch vụ bên ngoài.

---

## 1. Kiến trúc & Cô lập Origin (RFC 6454 / RFC 6265)

| Thành phần | Tệp nguồn | Origin | Client ID | Cookie phiên (`HttpOnly; SameSite=Lax; Path=/`) | Vai trò |
|---|---|---|---|---|---|
| **OP / IdP (tự xây dựng)** | `op_server.mjs` | `http://127.0.0.1:4000` | — | `op_sso_sid` | Xác thực tập trung, Discovery, JWKS (RS256), Authorization Code + PKCE `S256`, Token, UserInfo, Revoke (RFC 7009), RP-Initiated & Back-Channel Logout |
| **RP1** | `rp1_server.mjs` | `http://127.0.0.2:4001` | `rp1-portal` | `rp1_tx`, `rp1_sid` | Cổng Dịch vụ Sinh viên |
| **RP2** | `rp2_server.mjs` | `http://127.0.0.3:4002` | `rp2-docs` | `rp2_tx`, `rp2_sid` | Hệ thống Quản lý Tài liệu |
| **Tamper OP** | `tamper_op.mjs` | Ephemeral `127.0.0.1:<port>` | — | — | OP giả lập tiêm lỗi chạy tách biệt cho kiểm thử âm tính (`NC-03a`, `NC-03b`, `NC-09`, `NC-10`) trên RP nguyên bản |
| **Certified Third-Party OP** | `third_party_op/certified_op_server.mjs` | `http://127.0.0.4:4004` | — | `_session` | OpenID Foundation Certified `panva/node-oidc-provider` (`v9.16.1`) để kiểm chứng liên thông độc lập với RP1 & RP2 |

Tài khoản demo cục bộ: `sv001` / `AnM@2026!` (`Nguyễn Văn An`, `sub = hust-sv-20220001`).

### Chế độ cấu hình QA (`LAB_SECURITY_PROFILE`)

Biến môi trường `LAB_SECURITY_PROFILE` hỗ trợ so sánh hồi quy trước/sau khi áp dụng lớp phòng thủ:
- `hardened` *(mặc định)*: Bật đầy đủ toàn bộ kiểm soát bảo mật theo RFC 9700, OIDC Core 1.0 và RFC 8725.
- `baseline`: Tắt các cơ chế phòng vệ mục tiêu để tái hiện trực tiếp lỗ hổng (prefix `redirect_uri` + `/out?next=` trên RP1, Implicit Flow `response_type=token`, bỏ qua kiểm tra PKCE/`state`/`nonce`/RS256/`alg=none`/`aud`/code reuse/`redirect_uri` tại `/token`).

---

## 2. Bộ kiểm thử bảo mật động (12 nhóm kiểm soát / 13 phép thử)

| Nhóm | Kịch bản tấn công / vòng đời | Tham chiếu chuẩn | `baseline` | `hardened` |
|---|---|---|---|---|
| `NC-01` | Sai PKCE `code_verifier` tại `POST /token` | RFC 7636 §4.6, RFC 9700 §2.1.1 | `200` (cấp token) | `400 invalid_grant` |
| `NC-02` | Chèn callback chưa khởi tạo (`rp1_tx` rỗng) / sai `state` (Login-CSRF) | RFC 6749 §10.12, RFC 9700 §4.7 | `200` (tạo phiên nạn nhân) | `403 invalid_state` |
| `NC-03a` | ID Token sai `nonce` (qua `tamper_op.mjs` → `rp1_server.mjs`) | OIDC Core 1.0 §3.1.3.7 | `200` (tạo phiên) | `401 nonce_mismatch` |
| `NC-03b` | Giả mạo chữ ký RS256 (qua `tamper_op.mjs` → `rp1_server.mjs`) | OIDC Core 1.0 §3.1.3.7, RFC 8725 §3.3 | `200` (tạo phiên) | `401 invalid_signature` |
| `NC-04` | Phát lại Authorization Code tại `POST /token` + thu hồi token cũ | RFC 6749 §4.1.2, RFC 9700 §4.5.2 | `200` (cấp trùng token) | `400 invalid_grant` + `/userinfo 401` |
| `NC-05` | `redirect_uri` trỏ về host chưa đăng ký tại `GET /authorize` | RFC 6749 §4.1.2.1, RFC 9700 §4.1 | `302` (chuyển hướng ra ngoài) | `400 invalid_request` (0 `Location`) |
| `NC-06` | `redirect_uri` dạng prefix/path-traversal (`/callback/../out?next=...`) | RFC 9700 §4.1.1 | `302` qua `/out` → `Location` ngoài | `400 invalid_request` (0 `Location`) |
| `NC-07` | Legacy Implicit Flow (`response_type=token`) | RFC 9700 §2.1.2 | `302` lộ `#access_token=` | `400 unsupported_response_type` |
| `NC-08` | Sai lệch `redirect_uri` tại `POST /token` | RFC 6749 §4.1.3, RFC 9700 §4.1 | `200` (cấp token) | `400 invalid_grant` |
| `NC-09` | JWT không ký `alg=none` (qua `tamper_op.mjs` → `rp1_server.mjs`) | RFC 8725 §3.1 | `200` (tạo phiên) | `401 unsupported_alg` |
| `NC-10` | Phát lại ID Token chéo RP (`aud=rp1-portal` gửi tới `rp2_server.mjs`) | OIDC Core 1.0 §3.1.3.7, RFC 8725 §3.9 | `200` (tạo phiên trên RP2) | `401 invalid_aud` |
| `SC-D1` | Thu hồi token `POST /revoke` → `GET /userinfo` | RFC 7009 §2.1–2.2 | — | `/userinfo` `200` → `401 invalid_token` |
| `SC-D2` | RP-Initiated Logout + Back-Channel Logout (`logout+jwt`) | OIDC Logout 1.0 | — | Xóa `op_sso_sid`, RP1 & RP2 `401` |

---

## 3. Kiểm chứng đối chiếu độc lập với `panva/node-oidc-provider` (`Option 3`)

Ngoài OP tự xây dựng (`op_server.mjs`), RP1 và RP2 của Nhóm 15 được kiểm chứng liên thông trực tiếp với OpenID Provider chuẩn hóa **OpenID Foundation Certified** (`panva/node-oidc-provider` v9.16.1 tại `http://127.0.0.4:4004`) qua kịch bản tự động `run_third_party_interop.py`:

- `TP-A`: RP1 Discovery (`/.well-known/openid-configuration`) + Authorization Code + PKCE `S256` + xác minh RS256 ID Token qua `/jwks` và cấp cookie `rp1_sid`.
- `TP-B`: RP2 Silent SSO (`0 POST` đăng nhập lại), nhận ID Token riêng (`aud="rp2-docs"`, `nonce` khác biệt) và cấp `rp2_sid`.
- `TP-NC-01`: OP chuẩn hóa từ chối `redirect_uri` path-traversal (`/callback/../out`) bằng HTTP `400` (0 header `Location`).
- `TP-NC-02`: OP chuẩn hóa từ chối `response_type=token` với mã lỗi `unsupported_response_type`.
- `TP-NC-03`: OP chuẩn hóa từ chối PKCE `code_verifier` sai bằng `400 invalid_grant`.
- `TP-NC-04`: OP chuẩn hóa từ chối `redirect_uri` không khớp tại `/token` bằng `400 invalid_grant`.
- `TP-NC-05`: OP chuẩn hóa từ chối phát lại authorization code bằng `400 invalid_grant`.
- `TP-D`: Thu hồi token RFC 7009 (`POST /token/revocation` → `GET /me` `401`) và RP-Initiated + Back-Channel Logout làm vô hiệu đồng thời cả `RP1` và `RP2` (`401`).

---

## 4. Hướng dẫn chạy nhanh (1 lệnh)

Yêu cầu: **Node.js ≥ 20** (đã kiểm chứng trên `v24.15.0`) và **Python ≥ 3.11** (đã kiểm chứng trên `3.14.3` cùng `websockets` cho CDP).

```powershell
# 1. Kiểm tra unit test xác minh token tại RP (13/13 pass)
node test_rp_verify.mjs

# 2. Chạy toàn bộ thực nghiệm tự động với OP tự xây dựng (Kịch bản A-D, 12/12 kiểm soát động, Edge CDP, đối chiếu baseline-vs-hardened)
python run_experiment.py

# 3. Cài đặt và chạy kiểm chứng liên thông độc lập với panva/node-oidc-provider (8/8 pass)
npm --prefix third_party_op install
python run_third_party_interop.py
```

Chạy thủ công để trình diễn trực tiếp trên trình duyệt:

```powershell
# Bộ lab chính (mặc định LAB_SECURITY_PROFILE=hardened; đổi thành baseline để demo trước khi vá)
$env:LAB_SECURITY_PROFILE = "hardened"
node op_server.mjs
node rp1_server.mjs
node rp2_server.mjs

# Hoặc chạy RP1/RP2 trỏ tới OP chuẩn hóa panva/node-oidc-provider (port 4004)
node third_party_op/certified_op_server.mjs
$env:OP_ISSUER = "http://127.0.0.4:4004"
node rp1_server.mjs
node rp2_server.mjs
```

Bằng chứng tự động được lưu trong `evidence/`:
- `evidence/summary.json` — Tổng hợp số liệu, runtime, trạng thái cổng và kiểm tra 0 rò rỉ bí mật.
- `evidence/security_controls.json` — Kết quả chi tiết `NC-01`..`NC-10` và `SC-D1`, `SC-D2`.
- `evidence/regression_summary.json` — Bảng đối chiếu hồi quy `baseline` vs `hardened` trên 11 phép thử âm tính.
- `evidence/third_party_interop.json` — Kết quả & HTTP trace 8 phép thử liên thông với `panva/node-oidc-provider`.
- `evidence/http_traces.json` — Vết HTTP từng hop đã che giấu bí mật (`***REDACTED***`).
- `evidence/op_server.log`, `evidence/rp1_server.log`, `evidence/rp2_server.log` — Nhật ký JSONL đồng bộ.

---

## 5. Kịch bản Trình diễn Bảo vệ (Viva Demo Script — 5 phút)

1. **Phút 0:00 – 1:00 | Kiến trúc & Cô lập Origin:**
   Giới thiệu 3 tiến trình độc lập (`127.0.0.1:4000` OP, `127.0.0.2:4001` RP1, `127.0.0.3:4002` RP2). Chỉ ra mỗi origin chỉ giữ cookie `HttpOnly; SameSite=Lax` của riêng mình (`op_sso_sid`, `rp1_sid`, `rp2_sid`).
2. **Phút 1:00 – 2:00 | Đăng nhập lần đầu & Silent SSO:**
   Mở `http://127.0.0.2:4001/` → chuyển hướng tới OP `/authorize` (kèm `state`, `nonce`, `code_challenge` `S256`) → đăng nhập `sv001` → mở DevTools `Application -> Cookies` trên RP1. Chuyển sang `http://127.0.0.3:4002/` → đăng nhập thầm lặng `0 POST /login`, nhận ID Token mới với `aud="rp2-docs"` và `nonce` riêng.
3. **Phút 2:00 – 3:30 | Kiểm chứng Phòng thủ, Hồi quy & OP chuẩn hóa:**
   Chạy `node test_rp_verify.mjs` (13/13), `python run_experiment.py` (10/10 nhóm `NC` + 2/2 vòng đời = 12/12 kiểm soát đạt, `regression_verified: true`), và `python run_third_party_interop.py` (8/8 kiểm chứng liên thông với `panva/node-oidc-provider`).
4. **Phút 3:30 – 4:30 | Thu hồi Token & Single Logout:**
   Bấm **Đăng xuất SSO** trên RP2 → OP xóa `op_sso_sid` (`Max-Age=0`) và gửi `logout+jwt` qua back-channel tới cả RP1 và RP2. Quay lại RP1 để chứng minh phiên đã bị hủy và buộc đăng nhập lại.
5. **Phút 4:30 – 5:00 | Tổng kết & Hỏi đáp:**
   Kiểm tra `evidence/summary.json` (`leaks_found: 0`, tất cả cổng giải phóng sạch sẽ) và trả lời câu hỏi hội đồng.
