"""
Script kiểm tra toàn bộ hệ thống — chạy: python test_system.py

In ra bảng PASS/FAIL cho từng tính năng để biết hệ thống đã làm được gì.
"""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

# ── helpers ──────────────────────────────────────────────────────────

PASS = 0
FAIL = 0
results: list[tuple[str, str, bool, str]] = []


def check(name: str, category: str, ok: bool, detail: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        status = "PASS"
    else:
        FAIL += 1
        status = "FAIL"
    results.append((category, name, ok, detail))
    icon = "[OK]" if ok else "[X]"
    print(f"  [{status}] {icon} {name}" + (f" -- {detail}" if detail else ""))


def section(title: str) -> None:
    print(f"\n{'-' * 60}")
    print(f"  {title}")
    print(f"{'-' * 60}")


# ── 1. Core BE ───────────────────────────────────────────────────────

def test_core_be() -> None:
    section("1. CORE — Batch Encryption (Construction 1)")
    from core.batch_encryption import decrypt, encrypt, pre_dec, setup
    from core.nizk import verify
    from core.pairing_group import fq12_from_coeffs

    for ell in [1, 2, 4]:
        ek_pub, ek_sec = setup(ell)
        msgs = [fq12_from_coeffs([(i + 1) * 100 + k for k in range(12)]) for i in range(ell)]
        cts = [encrypt(ek_pub, m) for m in msgs]

        nizk_ok = all(verify(ek_pub.ek_sum, ct.c1, ct.c2, ct.proof) for ct in cts)
        check(f"NIZK verify (ell={ell})", "Core BE", nizk_ok)

        sbk = pre_dec(ek_sec, cts)
        check(f"PreDec tạo sbk (ell={ell})", "Core BE", sbk is not None)

        rec = decrypt(ek_pub, sbk, cts) if sbk else None
        match = rec is not None and all(rec[i] == msgs[i] for i in range(ell))
        check(f"Dec roundtrip (ell={ell})", "Core BE", match, "message gốc = message giải mã")


# ── 2. Core BTE ──────────────────────────────────────────────────────

def test_core_bte() -> None:
    section("2. CORE — Batch Threshold Encryption (Construction 2)")
    from core.batch_threshold import (
        bte_encrypt,
        combine_shares,
        pre_dec_share,
        threshold_decrypt,
        threshold_setup,
    )
    from core.pairing_group import fq12_from_coeffs

    ell, n, t = 2, 5, 3
    pub, sec = threshold_setup(ell, n, t)
    msgs = [fq12_from_coeffs([(i + 7) * 50 + k for k in range(12)]) for i in range(ell)]
    cts = [bte_encrypt(pub.ek, m) for m in msgs]

    shares, ids = [], []
    for party in sec.parties[:t]:
        s = pre_dec_share(pub.ek.ek_sum, party, cts)
        if s:
            shares.append(s)
            ids.append(party.party_id)

    check("PreDec share (t party)", "Core BTE", len(shares) == t)

    sbk = combine_shares(t, ids, shares)
    rec = threshold_decrypt(pub, sbk, cts)
    match = rec is not None and all(rec[i] == msgs[i] for i in range(ell))
    check("Combine + Dec threshold", "Core BTE", match, f"{t}-of-{n} parties")


# ── 3. File encryption ─────────────────────────────────────────────

def test_file_crypto() -> None:
    section("3. FILE — Mã hóa file hybrid (AES + BE/BTE)")
    from core.file_crypto import (
        batch_decrypt_files,
        batch_encrypt_files,
        compute_sbk_from_secret,
        threshold_decrypt_files,
        threshold_encrypt_files,
    )

    files = [("test_a.txt", b"Hello Batch Encryption"), ("test_b.txt", b"File thu 2 trong lo")]

    pkg, sk = batch_encrypt_files(files, ell=4)
    check("BE encrypt files", "File", len(pkg.files) == 2)
    check("Padding khi n < ell", "File", len(pkg.padding_ciphertexts or []) == 2)
    check("Package có NIZK proof", "File", all("proof" in f.be_ciphertext for f in pkg.files))

    out = batch_decrypt_files(pkg, sk)
    be_ok = len(out) == 2 and out[0] == ("test_a.txt", b"Hello Batch Encryption") and out[1][1] == b"File thu 2 trong lo"
    check("BE decrypt files (nội dung đúng)", "File", be_ok)

    sbk = compute_sbk_from_secret(pkg, sk)
    out_manual = batch_decrypt_files(pkg, sbk=sbk)
    manual_ok = len(out_manual) == 2 and out_manual[0][1] == b"Hello Batch Encryption"
    check("PreDec thủ công + Dec sbk (ell=4, n=2)", "File", manual_ok)

    three = [("a.txt", b"A"), ("b.txt", b"B"), ("c.txt", b"C")]
    pkg3, sk3 = batch_encrypt_files(three, ell=4)
    sbk3 = compute_sbk_from_secret(pkg3, sk3)
    out3 = batch_decrypt_files(pkg3, sbk=sbk3)
    three_ok = len(out3) == 3 and all(out3[i][1] == three[i][1] for i in range(3))
    check("ell=4 nhưng chỉ 3 file (padding)", "File", three_ok)

    pkg2, sec = threshold_encrypt_files(files, n=5, t=3, ell=2)
    parties = [(p.party_id, p) for p in sec.parties[:3]]
    out2 = threshold_decrypt_files(pkg2, parties, [1, 2, 3])
    bte_ok = out2[0][1] == b"Hello Batch Encryption"
    check("BTE decrypt files", "File", bte_ok)


# ── 4. API (nếu server đang chạy) ──────────────────────────────────

def test_api(base: str = "http://127.0.0.1:8000") -> None:
    section("4. API — Kiểm tra server web (tùy chọn)")
    try:
        import requests
    except ImportError:
        check("requests library", "API", False, "pip install requests")
        return

    ports = [8000, 8080, 8765, 8888, 9000]
    session = requests.Session()
    ok_base = None

    for port in ports:
        url = f"http://127.0.0.1:{port}"
        try:
            r = session.get(f"{url}/api/info", timeout=2)
            if r.status_code == 200:
                ok_base = url
                break
        except Exception:
            continue

    if not ok_base:
        check("Server đang chạy", "API", False, "Chạy: python -m app.main rồi test lại")
        return

    check("Server đang chạy", "API", True, ok_base)

    info = session.get(f"{ok_base}/api/info").json()
    check("GET /api/info", "API", "algorithms" in info, str(len(info.get("algorithms", []))) + " thuật toán")

    r = session.post(f"{ok_base}/api/setup", data={"mode": "be", "ell": "4"})
    check("POST /api/setup", "API", r.status_code == 200)
    sid = r.json().get("session_id", "")

    files = [
        ("files", ("demo.txt", b"API test content", "text/plain")),
    ]
    r2 = session.post(f"{ok_base}/api/encrypt", data={"session_id": sid}, files=files)
    check("POST /api/encrypt", "API", r2.status_code == 200)

    r3 = session.post(f"{ok_base}/api/predec", data={"session_id": sid})
    sbk = r3.json().get("sbk", "")
    check("POST /api/predec → sbk", "API", bool(sbk))

    r4 = session.post(f"{ok_base}/api/decrypt", data={"session_id": sid, "sbk": sbk})
    dec_ok = r4.status_code == 200 and r4.json().get("ok")
    check("POST /api/decrypt", "API", dec_ok)


# ── 5. Tổng kết ─────────────────────────────────────────────────────

def print_summary() -> None:
    section("TONG KET -- He thong da lam duoc gi")

    categories: dict[str, list] = {}
    for cat, name, ok, detail in results:
        categories.setdefault(cat, []).append((name, ok, detail))

    capability_map = {
        "Core BE": [
            "Setup sinh khóa (ek, sk, dk)",
            "Enc mã hóa message vào GT",
            "SE-NIZK proof (CCA-2)",
            "PreDec tạo sbk (1 phần tử G₁)",
            "Dec giải mã cả lô",
        ],
        "Core BTE": [
            "Threshold setup (Shamir t-of-N)",
            "PreDec share mỗi party",
            "Combine shares → sbk",
            "Giải mã threshold",
        ],
        "File": [
            "AES-256-GCM mã hóa nội dung file",
            "BE mã hóa AES key theo lô",
            "BTE mã hóa file threshold",
            "Giải mã và khôi phục nội dung gốc",
        ],
        "API": [
            "Web server FastAPI",
            "REST API Setup/Enc/PreDec/Dec",
            "Upload file qua HTTP",
        ],
    }

    for cat, caps in capability_map.items():
        cat_results = categories.get(cat, [])
        cat_pass = sum(1 for _, ok, _ in cat_results if ok)
        cat_total = len(cat_results)
        status = "HOAT DONG" if cat_total > 0 and cat_pass == cat_total else ("MOT PHAN" if cat_pass > 0 else "CHUA TEST")
        print(f"\n  [{status}] {cat}")
        for cap in caps:
            print(f"         • {cap}")

    print(f"\n  Ket qua: {PASS} PASS / {FAIL} FAIL / {PASS + FAIL} tong")
    if FAIL == 0:
        print("\n  >>> Tat ca test deu PASS -- he thong hoat dong dung.")
    else:
        print(f"\n  >>> Co {FAIL} test FAIL -- xem chi tiet phia tren.")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    print("=" * 60)
    print("  KIEM TRA HE THONG BATCH ENCRYPTION")
    print("=" * 60)

    test_core_be()
    test_core_bte()
    test_file_crypto()

    if "--api" in sys.argv:
        test_api()
    else:
        print("\n  (Bỏ qua test API — chạy server trước, rồi: python test_system.py --api)")

    print_summary()
