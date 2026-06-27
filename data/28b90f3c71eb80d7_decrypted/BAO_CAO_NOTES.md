

Trong mã hóa công khai truyền thống, để giải mã **ℓ ciphertext** cần **ℓ khóa giải mã** riêng biệt. **Batch Encryption (BE)** cho phép người giữ secret key công bố **một pre-decryption key (sbk) duy nhất** — kích thước cố định O(1) — để giải mã **cả một lô** gồm tối đa ℓ ciphertext, trong khi ciphertext ngoài lô vẫn bảo mật.

**Batch Threshold Encryption (BTE)** mở rộng BE: secret key được chia cho **N party** theo ngưỡng **t-of-N** (Shamir). Mỗi party chỉ publish **một share** của sbk; ghép **t share** → sbk hoàn chỉnh → giải mã cả lô.

### 1.2. Mục tiêu hệ thống đã xây dựng

| Mục tiêu | Mô tả |
|----------|-------|
| Triển khai core crypto | BE, BTE, NIZK theo Construction 1–4 trong paper |
| Ứng dụng thực tế | Mã hóa **nhiều file** trong một lô (batch file encryption) |
| Giao diện minh họa | Web UI 4 bước: Setup → Enc → PreDec → Dec |
| Minh họa lý thuyết | Chứng minh được khái niệm sbk succinct, threshold, CCA-2 |

### 1.3. Ứng dụng thực tế trong paper (tham khảo báo cáo)

| Ứng dụng | Mô tả | Hệ thống hiện tại |
|----------|-------|-------------------|
| **Encrypted Mempool** | Giao dịch blockchain mã hóa trước khi vào block → chống MEV | Mô phỏng qua BTE + batch file |
| **Time-lock Encrypted Storage** | Dữ liệu mã hóa giải mã theo thời gian / epoch | Chưa triển khai |

---

## 2. CÔNG NGHỆ & THƯ VIỆN SỬ DỤNG

### 2.1. Ngôn ngữ & runtime

| Công nghệ | Phiên bản | Vai trò |
|-----------|-----------|---------|
| **Python** | 3.10+ (dev: 3.13) | Ngôn ngữ chính toàn bộ hệ thống |

### 2.2. Mật mã học (Cryptography)

| Thư viện | Package | Vai trò |
|----------|---------|---------|
| **py-ecc** | `py-ecc>=8.0.0` | Pairing BLS12-381: nhóm G₁, G₂, G_T, pairing `e: G₁ × G₂ → G_T` |
| **cryptography** | `cryptography>=42.0.0` | AES-256-GCM mã hóa nội dung file (hybrid layer) |

**Đường cong elliptic:** **BLS12-381**
- Nhóm G₁, G₂: order prime `p` (scalar field ~255 bit)
- GT: field FQ₁₂ (extension field 12)
- Pairing bilinear: `e([a]₁, [b]₂) = [ab]_T` (multiplicative trong GT)

**Kỹ thuật toán học cốt lõi:**
- Partial fraction decomposition: `p_i(X) = 1/(X + i)`
- Bilinear pairing
- Shamir secret sharing (t-of-N)
- Fiat-Shamir transform (NIZK)
- AES-GCM (authenticated encryption)

### 2.3. Backend web

| Thư viện | Vai trò |
|----------|---------|
| **FastAPI** | REST API framework, xử lý upload file, form data |
| **Uvicorn** | ASGI server chạy ứng dụng |
| **python-multipart** | Parse multipart/form-data (upload file) |

### 2.4. Frontend

| Công nghệ | Vai trò |
|-----------|---------|
| **HTML5** | Cấu trúc giao diện |
| **CSS3** | Giao diện dark theme, responsive |
| **JavaScript (vanilla)** | Gọi API, điều khiển workflow 4 bước |

> Không dùng React/Vue — frontend thuần để đơn giản hóa demo.

### 2.5. Lưu trữ & serialization

| Cơ chế | Mô tả |
|--------|-------|
| **JSON** | Lưu gói mã hóa `encrypted_batch.json`, session metadata |
| **Base64** | Serialize điểm elliptic curve (G₁, G₂, G_T) |
| **ZIP** | Đóng gói file đã giải mã để tải về |
| **In-memory dict** | Session server lưu secret key tạm (demo) |

---

## 3. KIẾN TRÚC HỆ THỐNG

```
┌─────────────────────────────────────────────────────────────┐
│                     TRÌNH DUYỆT (Browser)                    │
│   index.html + style.css + app.js                           │
│   Workflow: Setup → Enc → PreDec → Dec                      │
└──────────────────────────┬──────────────────────────────────┘
                           │ HTTP REST
┌──────────────────────────▼──────────────────────────────────┐
│                   app/main.py (FastAPI)                        │
│   /api/setup | /api/encrypt | /api/predec | /api/decrypt      │
└──────────────────────────┬──────────────────────────────────┘
                           │
        ┌──────────────────┼──────────────────┐
        ▼                  ▼                  ▼
┌───────────────┐  ┌───────────────┐  ┌───────────────────┐
│ file_crypto   │  │ batch_encrypt │  │ batch_threshold   │
│ (AES + BE)    │  │ (Constr. 1)   │  │ (Constr. 2, 3)    │
└───────┬───────┘  └───────┬───────┘  └─────────┬─────────┘
        │                  │                    │
        └──────────────────┼────────────────────┘
                           ▼
              ┌────────────────────────┐
              │  nizk.py (Constr. 4)   │
              │  pairing_group.py      │
              │  field_math.py         │
              └────────────────────────┘
                           │
                           ▼
              ┌────────────────────────┐
              │  py-ecc BLS12-381      │
              └────────────────────────┘
```

### Cấu trúc thư mục

```
codecrypto/
├── main.py                 # Entry point — python main.py
├── requirements.txt        # Dependencies
├── test_core.py            # Unit test BE roundtrip
├── docs/
│   └── BAO_CAO_NOTES.md    # File ghi chú này
├── core/                   # Lớp mật mã học
│   ├── field_math.py
│   ├── pairing_group.py
│   ├── nizk.py
│   ├── batch_encryption.py
│   ├── batch_threshold.py
│   └── file_crypto.py
├── app/                    # Lớp ứng dụng web
│   ├── main.py             # FastAPI routes
│   └── static/
│       ├── index.html
│       ├── style.css
│       └── app.js
└── data/                   # Output runtime (JSON, ZIP)
```

---

## 4. CHI TIẾT TỪNG MODULE CORE

### 4.1. `core/field_math.py` — Toán học trường hữu hạn

**Chức năng:** Các phép toán trên trường F_p và công thức partial fraction.

| Hàm | Mô tả |
|-----|-------|
| `mod_inv(a)` | Nghịch đảo modular: `a⁻¹ mod p` |
| `mod_add`, `mod_sub` | Cộng/trừ modular |
| `random_scalar()` | Sinh scalar ngẫu nhiên ∈ F_p |
| `eval_pi(x, i)` | Tính `p_i(x) = 1/(x + i) mod p` |
| `inv_diff(j, i)` | Tính `1/(j - i) mod p` — hệ số phân tích phân số |
| `lagrange_coefficients(indices, j)` | Hệ số Lagrange λ_j để nội suy Shamir tại 0 |
| `shamir_share(secret, t, n)` | Chia secret t-of-N cho N party (id 1..n) |
| `shamir_reconstruct(shares)` | Ghép secret từ ≥ t shares |

**Ý nghĩa trong paper:** Partial fraction là nền tảng toán học của Construction 1. Observation 1 trong paper:

```
p_i(X) · p_j(X) = 1/(j-i) · (p_i(X) - p_j(X))   với i ≠ j
```

Cho phép biểu diễn sbk dưới dạng **một phần tử nhóm duy nhất** thay vì ℓ phần tử.

---

### 4.2. `core/pairing_group.py` — Bao bọc BLS12-381

**Chức năng:** Wrapper cho nhóm elliptic và pairing; serialize/deserialize cho lưu trữ JSON.

| Hàm / Nhóm | Mô tả |
|------------|-------|
| `e(g1, g2)` | Pairing bilinear `G₁ × G₂ → G_T` |
| `g1(scalar)`, `g2(scalar)` | Nhân scalar với generator `[s]ᵢ` |
| `g1_lincomb`, `g1_add_pts`, `g1_sub`, `g1_scale` | Đại số trên G₁ |
| `gt_add(a, b)` | **Nhân** trong GT (`a * b`) — GT là nhóm multiplicative |
| `gt_sub(a, b)` | **Chia** trong GT (`a * b⁻¹`) |
| `gt_scale(gt, s)` | Lũy thừa `gt^s` |
| `serialize_g1/g2/gt` | Encode → Base64 JSON |
| `deserialize_g1/g2/gt` | Decode ← Base64 JSON |
| `fq12_coeffs`, `fq12_from_coeffs` | Chuyển đổi phần tử GT ↔ list coefficients |

**Lưu ý kỹ thuật quan trọng (ghi báo cáo):**  
Trong paper, ký hiệu GT thường dùng dạng additive `[m]_T`. Trong implementation (py-ecc), GT là **nhóm nhân** FQ₁₂ — phép "cộng" message thực chất là **nhân** phần tử GT.

---

### 4.3. `core/nizk.py` — SE-NIZK (Construction 4)

**Chức năng:** Non-Interactive Zero-Knowledge Proof chứng minh ciphertext được tạo đúng.

**Relation R_{x₀}:**
```
x₁ = [w]₁  ∧  x₂ = w · x₀
```
Trong đó:
- `x₀ = ek[1]` (tổng partial fractions trong G₁)
- `x₁ = ct[1] = [r]₁` (randomness)
- `x₂ = ct[2] = r · x₀`
- `w = r` (witness)

| Hàm / Class | Mô tả |
|-------------|-------|
| `NIZKProof` | Dataclass: `w_hat`, `x1_prime`, `x2_prime` |
| `prove(x0, x1, x2, w)` | Sinh proof Schnorr + Fiat-Shamir (SHA-256) |
| `verify(x0, x1, x2, proof)` | Kiểm tra proof hợp lệ |
| `extract_witness(...)` | Stub extractor (chưa đầy đủ straightline AGM) |

**Vai trò bảo mật:** Đạt **CCA-2** (Chosen Ciphertext Attack) — adversary không thể sửa ciphertext mà vẫn pass verify. PreDec từ chối batch nếu bất kỳ proof nào invalid.

**Kích thước proof (paper):** `2|G₂| + |F_p|` — nhỏ hơn BEAT-MEV.

---

### 4.4. `core/batch_encryption.py` — BE (Construction 1)

**Chức năng:** Triển khai đầy đủ 4 thuật toán Batch Encryption.

#### Data classes

| Class | Trường | Mô tả |
|-------|--------|-------|
| `BEKeys` | `ell, x, ek_sum, ek_p0, dk[]` | Bộ khóa (public + secret) |
| `BECiphertext` | `c1, c2, c3, proof, r` | Ciphertext + NIZK proof |

#### Thuật toán

**`setup(ell)` → (ek_pub, ek_sec)**

```
Chọn ngẫu nhiên x ← F_p
ek_sum = Σ_{i=-1}^{ℓ} [p_i(x)]₁
ek_p0  = [p_0(x)]₁
dk_i   = [p_i(x)]₂   với i ∈ [1..ℓ]
sk     = x
```

**`encrypt(ek, message)` → BECiphertext**

```
Chọn r ← F_p
ct[1] = [r]₁
ct[2] = r · ek_sum
ct[3] = (e([p_0]₁, [1]₂))^r · m     ← one-time pad trong GT
π     = NIZK.Prove((ct[1], ct[2]), r)
```

**`pre_dec(sk, ciphertexts)` → sbk | ⊥**

```
Verify tất cả NIZK proof
sbk = Σ_{i=1}^{ℓ} p_i(sk) · ct_i[1]    ← CHỈ 1 phần tử G₁
```

**`decrypt(dk, sbk, ciphertexts)` → messages[]**

```
Với mỗi j ∈ [1..ℓ]:
  Tính L_{j,1}, L_{j,2} qua pairing + partial fraction peeling
  R_j = j · ((j+1)·L_{j,1} - L_{j,2})   ← recover one-time pad
  m_j = ct_j[3] / R_j
```

#### Thông số hiệu năng (theo paper Bảng 1)

| Thông số | Kích thước |
|----------|------------|
| Public params `\|crs\|` | `2|G₁| + ℓ|G₂|` |
| Pre-decryption key `\|sbk\|` | `\|G₁\|` — **không phụ thuộc ℓ** |
| Ciphertext `\|ct\|` | `2|G₁| + |G_T| + \|NIZK\|` |

---

### 4.5. `core/batch_threshold.py` — BTE (Construction 2 & 3)

**Chức năng:** Threshold hóa BE bằng Shamir secret sharing.

#### Data classes

| Class | Mô tả |
|-------|-------|
| `BTEPartyKey` | Secret share của party: `party_id`, `shares[]` (ℓ field elements) |
| `BTEPublic` | Khóa công khai: `ell, n, t, ek, vk[][]` |
| `BTESecretBundle` | Toàn bộ party keys + master ek |

#### Thuật toán

| Hàm | Mô tả |
|-----|-------|
| `threshold_setup(ell, n, t)` | Setup BE + Shamir share mỗi `p_i(x)` cho N party |
| `pre_dec_share(ek_sum, party, cts)` | Party j tính `sbk_j = Σ_i s_i^j · ct_i[1]` — **1 phần tử G₁** |
| `combine_shares(t, party_ids, shares)` | Lagrange interpolation trên G₁ → sbk hoàn chỉnh |
| `combine_robust(...)` | Construction 3: verify share + blame party gian lận |
| `threshold_decrypt(pub, sbk, cts)` | Gọi `decrypt()` của BE |

**Communication complexity (paper):**
- Truyền thống: O(N · ℓ) shares/block
- BTE: **O(N)** — mỗi validator 1 share sbk

**Secret key size:** O(ℓ) field elements / party (trade-off của scheme).

---

### 4.6. `core/file_crypto.py` — Lớp mã hóa file

**Chức năng:** Kết hợp AES-GCM (symmetric) + BE/BTE (asymmetric) — **Hybrid Encryption**.

#### Tại sao cần hybrid?

- BE chỉ mã hóa **1 phần tử GT** (~vài chục byte payload thực tế)
- File có thể lớn (MB, GB) → không thể nhét trực tiếp vào GT
- Giải pháp: AES mã hóa file; BE mã hóa **AES key + nonce**

#### Luồng mã hóa 1 file

```
File bytes
    │
    ├─► AES-256-GCM(key, nonce) → aes_ciphertext
    │
    └─► wrap = key(32B) + nonce(12B) = 44 bytes
            │
            └─► _wrap_to_gt(wrap) → message ∈ G_T
                    │
                    └─► BE.encrypt(ek, message) → be_ciphertext + NIZK
```

#### Classes & hàm chính

| Thành phần | Mô tả |
|------------|-------|
| `EncryptedFileEntry` | 1 file: `filename`, `aes_ciphertext`, `be_ciphertext` |
| `BatchFilePackage` | Cả lô: `version`, `mode`, `ell`, `public_keys`, `files[]` |
| `batch_encrypt_files(files, ell)` | Mã hóa danh sách file → package + secret key |
| `batch_decrypt_files(pkg, sk, sbk)` | Giải mã lô → `[(filename, bytes)]` |
| `threshold_encrypt_files(files, n, t)` | BTE encrypt |
| `threshold_decrypt_files(pkg, parties, ids)` | BTE decrypt với t party |

---

## 5. CÁC THUẬT TOÁN CHÍNH (THEO PAPER)

### 5.1. Bảng ánh xạ Construction → Code

| Paper | Tên | File | Trạng thái |
|-------|-----|------|------------|
| Construction 1 | Batch Encryption | `batch_encryption.py` | ✅ Hoàn thành |
| Construction 2 | Batch Threshold Encryption | `batch_threshold.py` | ✅ Hoàn thành |
| Construction 3 | Robust BTE | `batch_threshold.py` (`combine_robust`) | ✅ Code có, UI chưa |
| Construction 4 | SE-NIZK | `nizk.py` | ✅ Prove + Verify |

### 5.2. Tính chất bảo mật (lý thuyết paper)

| Tính chất | Mô tả |
|-----------|-------|
| **B-IND-CCA** | Semantic security với batch decryption queries |
| **Index-independent** | Không phụ thuộc index → chống censorship attack |
| **Epochless** | Không cần epoch ID → không phải mã hóa lại khi sai block |
| **Succinct sbk** | `\|sbk\| = |G₁|`, không phụ thuộc ℓ |
| **Censorship-resistant** | Attacker phải gửi O(ℓ) ciphertext để loại 1 target |

### 5.3. Giả định bảo mật (paper — phần lý thuyết)

- **q-StatRankDef** (Assumption 1): biến thể static của q-RankDef [19]
- Chứng minh trong **AGM** (Algebraic Group Model) + **ROM** (Random Oracle Model)
- Hệ thống **implement thuật toán**, chưa chứng minh formal

---

## 6. LỚP MÃ HÓA FILE (HYBRID ENCRYPTION)

### 6.1. Mô hình KEM-DEM

Hệ thống dùng mô hình **Key Encapsulation + Data Encapsulation**:

| Lớp | Thuật toán | Vai trò |
|-----|------------|---------|
| **DEM** (Data) | AES-256-GCM | Mã hóa nội dung file, xác thực integrity |
| **KEM** (Key) | Batch Encryption | Mã hóa (AES key ∥ nonce) vào GT |

### 6.2. Định dạng gói `encrypted_batch.json`

```json
{
  "version": 1,
  "mode": "be",
  "ell": 8,
  "public_keys": { "ek": { "ell", "ek_sum", "ek_p0", "dk" } },
  "files": [
    {
      "filename": "document.pdf",
      "aes_ciphertext": "<base64>",
      "be_ciphertext": {
        "c1": "<base64 G1>",
        "c2": "<base64 G1>",
        "c3": "<base64 GT>",
        "proof": { "w_hat", "x1_prime", "x2_prime" }
      }
    }
  ]
}
```

---

## 7. BACKEND API & GIAO DIỆN WEB

### 7.1. API Endpoints

| Method | Endpoint | Chức năng |
|--------|----------|-----------|
| GET | `/` | Trang chủ UI |
| POST | `/api/setup` | Khởi tạo khóa (BE hoặc BTE) |
| POST | `/api/encrypt` | Upload & mã hóa batch file |
| POST | `/api/predec` | Tạo sbk hoặc BTE shares |
| POST | `/api/decrypt` | Giải mã → ZIP |
| GET | `/api/download/{session_id}` | Tải JSON encrypted |
| GET | `/api/download-decrypted/{session_id}` | Tải ZIP decrypted |
| GET | `/api/info` | Metadata hệ thống |

### 7.2. Session management

- Mỗi lần Setup tạo `session_id` (16 hex chars)
- Secret key lưu trong `_sessions` dict (RAM)
- Package JSON lưu filesystem `data/`

### 7.3. Giao diện — 4 bước workflow

| Bước | UI Section | API | Thuật toán gọi |
|------|------------|-----|----------------|
| 1 | Setup | `/api/setup` | `setup()` / `threshold_setup()` |
| 2 | Enc | `/api/encrypt` | `batch_encrypt_files()` / `bte_encrypt()` |
| 3 | PreDec | `/api/predec` | `pre_dec()` / `pre_dec_share()` |
| 4 | Dec | `/api/decrypt` | `batch_decrypt_files()` / `threshold_decrypt_files()` |

---

## 8. LUỒNG XỬ LÝ END-TO-END

### 8.1. Chế độ BE (Batch Encryption)

```
[User] Chọn mode BE, ℓ=8
    │
    ▼
Setup ──► sinh (ek, sk, dk) ──► lưu session
    │
    ▼
Enc ──► với mỗi file:
    │       AES.encrypt(file) → aes_ct
    │       BE.encrypt(wrap_key) → be_ct + NIZK
    │       → lưu encrypted_batch.json
    ▼
PreDec ──► sbk = Σ p_i(sk)·ct_i[1]  (1 phần tử G₁)
    │
    ▼
Dec ──► BE.decrypt(dk, sbk, cts) → recover wrap keys
    │       AES.decrypt(aes_ct, wrap) → original files
    ▼
[User] Tải ZIP
```

### 8.2. Chế độ BTE (Threshold)

```
Setup ──► threshold_setup(ℓ, N=5, t=3)
    │       Shamir share p_i(x) cho 5 party
    ▼
Enc ──► giống BE (dùng ek chung)
    ▼
PreDec ──► mỗi party j: sbk_j = Σ s_i^j · ct_i[1]
    ▼
Combine ──► sbk = Σ λ_j · sbk_j  (t shares)
    ▼
Dec ──► giống BE
```

---

## 9. ĐIỂM HAY / ĐIỂM MẠNH CỦA HỆ THỐNG

### 9.1. Điểm hay về mật mã học

| # | Điểm mạnh | Giải thích |
|---|-----------|------------|
| 1 | **sbk cực ngắn** | Chỉ 1 phần tử G₁ (~48 bytes compressed) cho cả lô ℓ file — đúng tinh thần "succinct" của paper |
| 2 | **Partial fraction technique** | Kỹ thuật mới (2024) — hiệu quả hơn BEAT-MEV về `\|crs\|`, `\|sbk\|`, `\|ct\|` |
| 3 | **Index-independent** | Không cần gán index cho ciphertext → chống censorship attack |
| 4 | **Epochless** | Không cần epoch/block height → đơn giản hóa encrypted mempool |
| 5 | **CCA-2 qua NIZK** | Chống ciphertext malleability — proof gắn với mỗi ciphertext |
| 6 | **Threshold native** | BTE tích hợp sẵn — mô phỏng decentralized decryption |
| 7 | **Hybrid encryption** | Kết hợp tốc độ AES + bảo mật pairing-based BE |

### 9.2. Điểm hay về kiến trúc phần mềm

| # | Điểm mạnh | Giải thích |
|---|-----------|------------|
| 1 | **Tách lớp rõ ràng** | `core/` (crypto thuần) tách biệt `app/` (web) — dễ test, mở rộng |
| 2 | **Serialize JSON/Base64** | Ciphertext portable — lưu file, truyền mạng |
| 3 | **Workflow 4 bước trực quan** | Ánh xạ 1-1 với 4 thuật toán paper: Setup/Enc/PreDec/Dec |
| 4 | **2 chế độ trên cùng UI** | BE và BTE switch được — so sánh trực tiếp |
| 5 | **Test script** | `test_core.py` verify roundtrip độc lập UI |

### 9.3. So với các scheme trước (Bảng 1 paper — ghi báo cáo)

| Scheme | `\|crs\|` | `\|sbk\|` | Epochless | CR |
|--------|----------|----------|-----------|-----|
| Batch IBE [13] | 2\|G₁\|+ℓ\|G₂\| | \|G₂\| | ❌ | ✅ |
| BEAT-MEV [10] | (ℓ+1)\|G₁\|+ℓ²\|G₂\| | \|G₂\| | ✅ | ❌ |
| **Paper này** | **2\|G₁\|+ℓ\|G₂\|** | **\|G₁\|** | **✅** | **✅** |
| **Hệ thống** | Cùng cấu trúc | Cùng cấu trúc | ✅ | ✅ |

---

## 10. SO SÁNH VỚI PAPER GỐC

### 10.1. Đã làm đúng theo paper

- [x] Construction 1: Setup, Enc, PreDec, Dec
- [x] Construction 4: NIZK Prove + Verify
- [x] Construction 2: BTE Shamir threshold
- [x] Construction 3: `combine_robust` (code level)
- [x] Partial fraction `p_i(X) = 1/(X+i)`
- [x] BLS12-381 bilinear pairing
- [x] Pre-decryption key 1 group element
- [x] Index-independent, epochless design

### 10.2. Làm một phần / demo

- [~] Encrypted Mempool application → mô phỏng qua batch file + BTE
- [~] Robust blaming → có hàm, chưa có UI
- [~] Amortized 5 pairings/decrypt → chưa tối ưu performance
- [~] Multi-party network → tất cả party trên 1 server

### 10.3. Chưa làm (ghi phần hướng phát triển)

- [ ] Chứng minh bảo mật formal (AGM + ROM)
- [ ] Straightline simulation-extractable extractor đầy đủ
- [ ] Time-lock encrypted storage
- [ ] Blockchain / on-chain integration
- [ ] Adaptive adversary model
- [ ] Production key management (HSM, persistent storage)
- [ ] Wang et al. protocol (secret key 1 field element)

---

## 11. HẠN CHẾ HIỆN TẠI

| # | Hạn chế | Ảnh hưởng |
|---|---------|-----------|
| 1 | Secret key lưu RAM (session) | Tắt server = mất khóa giải mã |
| 2 | Performance Python + py-ecc | Chậm so với C/Rust implementation |
| 3 | ℓ max = 32 trên UI | Giới hạn batch size |
| 4 | BTE demo single-machine | Chưa phân tán thật |
| 5 | Chưa export/import secret key | Khó recovery sau restart |
| 6 | Chưa audit bảo mật | Chỉ phù hợp demo/học thuật |

---

## 12. GỢI Ý CẤU TRÚC BÁO CÁO

### Chương 1: Mở đầu
- Đặt vấn đề batch encryption, MEV, encrypted mempool
- Mục tiêu, phạm vi, phương pháp nghiên cứu

### Chương 2: Cơ sở lý thuyết
- Pairing-based cryptography, BLS12-381
- Partial fraction decomposition (Lemma 1 paper)
- Batch Encryption định nghĩa (Definition 1–3)
- Batch Threshold Encryption (Definition 4–8)
- NIZK, CCA-2 security game
- Hybrid encryption (AES-GCM + KEM)

### Chương 3: Phân tích thiết kế
- Kiến trúc 3 lớp (Core / API / UI)
- Construction 1–4 mapping
- Luồng dữ liệu BE và BTE
- Định dạng `encrypted_batch.json`

### Chương 4: Triển khai
- Công nghệ sử dụng (mục 2 file này)
- Chi tiết module `core/`
- API endpoints
- Giao diện người dùng

### Chương 5: Kiểm thử & đánh giá
- `test_core.py` — BE roundtrip
- Test mã hóa/giải mã file (BE + BTE)
- So sánh thông số với Bảng 1 paper
- Demo screenshots UI

### Chương 6: Kết luận & hướng phát triển
- Tóm tắt kết quả đạt được
- Hạn chế (mục 11)
- Hướng phát triển: blockchain integration, robust UI, performance, formal verification

---

## PHỤ LỤC — LỆNH CHẠY HỆ THỐNG

```powershell
# Cài đặt
pip install -r requirements.txt

# Chạy server
python main.py

# Test crypto core (không cần UI)
python test_core.py
```

---

## PHỤ LỤC — TÀI LIỆU THAM KHẢO CHÍNH

1. Boneh, Nema, Roy, Tas — *Efficient Batch Threshold Encryption Using Partial Fraction Techniques*
2. Jutla, Nema, Roy [19] — Threshold encryption, partial fraction technique gốc
3. Bormet et al. [10] — BEAT-MEV (scheme so sánh)
4. Choudhuri et al. [12] — Batch IBE (epoch-based)
5. py-ecc documentation — BLS12-381 implementation
6. NIST AES-GCM — Symmetric encryption standard

---

*Tài liệu tạo cho mục đích viết báo cáo. Cập nhật khi hoàn thiện thêm tính năng.*
