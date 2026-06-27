"""
Demo Batch Threshold Encryption (BTE) — Construction 2.

Chạy: python demo_bte.py

Mô phỏng N party, cần t party mới giải mã được (Shamir t-of-N).
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from core.batch_encryption import BEKeys
from core.batch_threshold import combine_shares, pre_dec_share
from core.file_crypto import all_batch_ciphertexts, threshold_decrypt_files, threshold_encrypt_files


def main() -> None:
    # Tham số demo — giảm ell để chạy nhanh hơn khi trình bày
    ell = 2
    n = 5
    t = 3

    files = [
        ("hop_dong.txt", b"NOI DUNG HOP DONG BAO MAT"),
        ("phu_luc.txt", b"Phu luc dinh kem"),
    ]

    print("=" * 60)
    print("  DEMO BTE — Batch Threshold Encryption")
    print(f"  ℓ={ell} file/lô · N={n} party · ngưỡng t={t}")
    print("=" * 60)

    t0 = time.perf_counter()
    print("\n[1] Setup + Enc (threshold_setup → Shamir chia key cho N party)...")
    pkg, secret = threshold_encrypt_files(files, n=n, t=t, ell=ell)
    ek_sum = BEKeys.from_dict(pkg.public_keys["ek"]).ek_sum
    out_pkg = Path("data") / "demo_bte_encrypted.json"
    out_pkg.parent.mkdir(exist_ok=True)
    out_pkg.write_text(json.dumps(pkg.to_dict(), indent=2), encoding="utf-8")
    print(f"    Đã mã hóa {len(files)} file → {out_pkg}")
    print(f"    mode={pkg.mode}, N={pkg.public_keys['n']}, t={pkg.public_keys['t']}")
    print(f"    ({time.perf_counter() - t0:.1f}s)")

    from core.file_crypto import all_batch_ciphertexts

    cts = all_batch_ciphertexts(pkg)

    print("\n[2] PreDec share — mỗi party tạo 1 share:")
    all_shares: list[tuple[int, str]] = []
    for party in secret.parties:
        share = pre_dec_share(ek_sum, party, cts)
        ok = "OK" if share else "FAIL"
        print(f"    Party {party.party_id}: {ok}")
        if share:
            all_shares.append((party.party_id, share))

    print(f"\n[3] Combine — cần ≥{t} party:")
    for label, party_ids in [
        ("2 party (THẤT BẠI — không đủ t)", [1, 2]),
        (f"{t} party (THÀNH CÔNG)", [1, 2, 3]),
        (f"{t} party khác (THÀNH CÔNG)", [2, 4, 5]),
    ]:
        selected = [(pid, next(s for p, s in all_shares if p == pid)) for pid in party_ids]
        shares = [s for _, s in selected]
        try:
            sbk = combine_shares(t, party_ids, shares)
            parties_arg = [(pid, next(p for p in secret.parties if p.party_id == pid)) for pid in party_ids]
            out = threshold_decrypt_files(pkg, parties_arg, party_ids)
            names = ", ".join(n for n, _ in out)
            print(f"    {label}: giải mã OK → [{names}]")
        except Exception as exc:
            print(f"    {label}: {exc}")

    print("\n[4] Kết quả cuối (party 1,2,3):")
    parties_ok = [(pid, next(p for p in secret.parties if p.party_id == pid)) for pid in [1, 2, 3]]
    decrypted = threshold_decrypt_files(pkg, parties_ok, [1, 2, 3])
    for name, data in decrypted:
        print(f"    {name}: {data.decode('utf-8', errors='replace')!r}")

    print("\n" + "=" * 60)
    print("  Demo BTE hoàn tất.")
    print("  Gói mã hóa: data/demo_bte_encrypted.json")
    print("=" * 60)


if __name__ == "__main__":
    main()
