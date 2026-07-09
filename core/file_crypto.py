"""Hybrid file encryption using Batch Encryption (AES-GCM + BE on GT)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from py_ecc.optimized_bls12_381 import FQ12

from core.batch_encryption import (
    BECiphertext,
    BEKeys,
    decrypt,
    encrypt,
    pre_dec,
    setup,
)
from core.batch_threshold import (
    BTEPublic,
    BTESecretBundle,
    combine_robust,
    combine_shares,
    pre_dec_share,
    threshold_decrypt,
    threshold_setup,
    bte_encrypt,
)
from core.pairing_group import deserialize_gt, fq12_coeffs, fq12_from_coeffs, serialize_gt


def _wrap_to_gt(wrap: bytes) -> FQ12:
    """Lossless encode AES key+nonce (44 bytes) into GT."""
    padded = wrap.ljust(48, b"\x00")
    coeffs = [int.from_bytes(padded[i * 4 : (i + 1) * 4], "big") for i in range(12)]
    return fq12_from_coeffs(coeffs)


def _gt_to_wrap(val: FQ12, length: int = 44) -> bytes:
    coeffs = [int(c) for c in val.coeffs]
    raw = b"".join((c % (2**32)).to_bytes(4, "big") for c in coeffs)
    return raw[:length]


def _encrypt_file_payload(data: bytes) -> tuple[bytes, bytes, bytes]:
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, data, None)
    wrap = key + nonce
    return ct, wrap, key


def _decrypt_file_payload(ciphertext: bytes, wrap_key: bytes) -> bytes:
    key = wrap_key[:32]
    nonce = wrap_key[32:44]
    return AESGCM(key).decrypt(nonce, ciphertext, None)


@dataclass
class EncryptedFileEntry:
    filename: str
    aes_ciphertext: str
    be_ciphertext: dict
    file_id: str | None = None
    index: int | None = None
    public_keys: dict | None = None

    def to_dict(self) -> dict:
        d = {
            "filename": self.filename,
            "aes_ciphertext": self.aes_ciphertext,
            "be_ciphertext": self.be_ciphertext,
        }
        if self.file_id is not None:
            d["file_id"] = self.file_id
        if self.index is not None:
            d["index"] = self.index
        if self.public_keys is not None:
            d["public_keys"] = self.public_keys
        return d


@dataclass
class BatchFilePackage:
    version: int
    mode: str
    ell: int
    public_keys: dict
    files: list[EncryptedFileEntry]
    sbk: str | None = None
    threshold_meta: dict | None = None
    padding_ciphertexts: list[dict] | None = None
    encryption_model: str = "batch"
    session_id: str | None = None
    profile_id: str | None = None

    def to_dict(self) -> dict:
        d = {
            "version": self.version,
            "mode": self.mode,
            "ell": self.ell,
            "encryption_model": self.encryption_model,
            "public_keys": self.public_keys,
            "files": [f.to_dict() for f in self.files],
            "file_count": len(self.files),
        }
        if self.session_id:
            d["session_id"] = self.session_id
        if self.profile_id:
            d["profile_id"] = self.profile_id
        if self.padding_ciphertexts:
            d["padding_ciphertexts"] = self.padding_ciphertexts
        if self.sbk:
            d["sbk"] = self.sbk
        if self.threshold_meta:
            d["threshold_meta"] = self.threshold_meta
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "BatchFilePackage":
        files = []
        for f in d["files"]:
            files.append(
                EncryptedFileEntry(
                    filename=f["filename"],
                    aes_ciphertext=f["aes_ciphertext"],
                    be_ciphertext=f["be_ciphertext"],
                    file_id=f.get("file_id"),
                    index=f.get("index"),
                    public_keys=f.get("public_keys"),
                )
            )
        return cls(
            version=d.get("version", 1),
            mode=d["mode"],
            ell=d["ell"],
            public_keys=d["public_keys"],
            files=files,
            sbk=d.get("sbk"),
            threshold_meta=d.get("threshold_meta"),
            padding_ciphertexts=d.get("padding_ciphertexts"),
            encryption_model=d.get("encryption_model", "batch"),
            session_id=d.get("session_id"),
            profile_id=d.get("profile_id"),
        )


def load_package_json(raw: bytes) -> BatchFilePackage:
    """Đọc encrypted_batch.json — báo lỗi rõ nếu nhầm file."""
    try:
        text = raw.decode("utf-8-sig").strip()
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(
            f"File JSON khong hop le ({e}). "
            "Hay chon dung encrypted_batch.json tu Buoc Enc. "
            "KHONG upload secret_key.json vao o nay."
        ) from e
    if "files" not in data:
        raise ValueError(
            "File khong phai encrypted_batch.json (thieu 'files'). "
            "Co the ban da chon nham secret_key.json?"
        )
    if "public_keys" not in data:
        raise ValueError("File thieu public_keys — tai lai encrypted_batch.json tu Buoc Enc")
    return BatchFilePackage.from_dict(data)


def is_per_file_package(pkg: BatchFilePackage) -> bool:
    return pkg.encryption_model == "per_file" or pkg.version >= 2


def file_indices(pkg: BatchFilePackage) -> list[int]:
    out: list[int] = []
    for i, entry in enumerate(pkg.files):
        out.append(int(entry.index if entry.index is not None else i + 1))
    return out


def get_file_entry(pkg: BatchFilePackage, file_index: int) -> EncryptedFileEntry:
    for entry in pkg.files:
        idx = entry.index if entry.index is not None else None
        if idx is not None and int(idx) == int(file_index):
            return entry
    pos = int(file_index) - 1
    if 0 <= pos < len(pkg.files):
        return pkg.files[pos]
    raise ValueError(f"Không tìm thấy file index {file_index}")


def _entry_public_ek(entry: EncryptedFileEntry, pkg: BatchFilePackage) -> BEKeys:
    if entry.public_keys and entry.public_keys.get("ek"):
        return BEKeys.from_dict(entry.public_keys["ek"])
    if pkg.public_keys.get("ek"):
        return BEKeys.from_dict(pkg.public_keys["ek"])
    raise ValueError("Thiếu public key cho file")


def decrypt_single_file_be(
    entry: EncryptedFileEntry,
    pkg: BatchFilePackage,
    sk: BEKeys | None = None,
    sbk: str | None = None,
) -> tuple[str, bytes]:
    ek = _entry_public_ek(entry, pkg)
    ct = BECiphertext.from_dict(entry.be_ciphertext)
    cts = [ct]
    if sbk is None:
        if sk is None:
            raise ValueError("Cần sbk hoặc secret key")
        sbk = pre_dec(sk, cts)
    if sbk is None:
        raise ValueError("sbk không hợp lệ")
    msgs = decrypt(ek, sbk, cts)
    if msgs is None:
        raise ValueError("Giải mã BE file thất bại")
    wrap = _gt_to_wrap(msgs[0], 44)
    aes_ct = base64.b64decode(entry.aes_ciphertext)
    return entry.filename, _decrypt_file_payload(aes_ct, wrap)


def decrypt_single_file_bte(
    entry: EncryptedFileEntry,
    pkg: BatchFilePackage,
    party_ids: list[int],
    share_strings: list[str],
) -> tuple[str, bytes]:
    result, _ = decrypt_single_file_bte_robust(entry, pkg, party_ids, share_strings)
    return result


def decrypt_single_file_bte_robust(
    entry: EncryptedFileEntry,
    pkg: BatchFilePackage,
    party_ids: list[int],
    share_strings: list[str],
) -> tuple[tuple[str, bytes], list[int]]:
    pub = BTEPublic(
        ell=1,
        n=entry.public_keys.get("n") if entry.public_keys else pkg.public_keys["n"],
        t=entry.public_keys.get("t") if entry.public_keys else pkg.public_keys["t"],
        ek=_entry_public_ek(entry, pkg),
        vk=(entry.public_keys or {}).get("vk") or pkg.public_keys.get("vk", []),
    )
    ct = BECiphertext.from_dict(entry.be_ciphertext)
    t_need = pub.t
    blamed: list[int] = []
    if pub.vk and party_ids and max(party_ids) <= len(pub.vk):
        party_vks = [pub.vk[pid - 1] for pid in party_ids]
        sbk, blamed = combine_robust(t_need, party_ids, share_strings, party_vks, [ct])
        if sbk is None:
            raise ValueError(
                f"Robust combine thất bại — party không hợp lệ: {blamed or party_ids}"
            )
    else:
        sbk = combine_shares(t_need, party_ids, share_strings)
    msgs = threshold_decrypt(pub, sbk, [ct])
    if msgs is None:
        raise ValueError("Giải mã BTE file thất bại")
    wrap = _gt_to_wrap(msgs[0], 44)
    aes_ct = base64.b64decode(entry.aes_ciphertext)
    return (entry.filename, _decrypt_file_payload(aes_ct, wrap)), blamed


def per_file_encrypt_be(
    files: list[tuple[str, bytes]],
) -> tuple[BatchFilePackage, list[dict]]:
    entries: list[EncryptedFileEntry] = []
    secrets: list[dict] = []
    n = len(files)
    for idx, (name, data) in enumerate(files, start=1):
        ek_pub, ek_sec = setup(1)
        aes_ct, wrap, _ = _encrypt_file_payload(data)
        ct = encrypt(ek_pub, _wrap_to_gt(wrap))
        file_id = f"f{idx}"
        entries.append(
            EncryptedFileEntry(
                filename=name,
                aes_ciphertext=base64.b64encode(aes_ct).decode(),
                be_ciphertext=ct.to_dict(),
                file_id=file_id,
                index=idx,
                public_keys={"ek": ek_pub.to_dict()},
            )
        )
        secrets.append({"index": idx, "file_id": file_id, "secret": ek_sec.to_dict()})
    pkg = BatchFilePackage(
        version=2,
        mode="be",
        ell=n,
        encryption_model="per_file",
        public_keys={"model": "per_file"},
        files=entries,
    )
    return pkg, secrets


def per_file_encrypt_bte(
    files: list[tuple[str, bytes]],
    n: int,
    t: int,
) -> tuple[BatchFilePackage, list[dict]]:
    entries: list[EncryptedFileEntry] = []
    secrets: list[dict] = []
    count = len(files)
    for idx, (name, data) in enumerate(files, start=1):
        pub, secret = threshold_setup(1, n, t)
        aes_ct, wrap, _ = _encrypt_file_payload(data)
        ct = bte_encrypt(pub.ek, _wrap_to_gt(wrap))
        file_id = f"f{idx}"
        entries.append(
            EncryptedFileEntry(
                filename=name,
                aes_ciphertext=base64.b64encode(aes_ct).decode(),
                be_ciphertext=ct.to_dict(),
                file_id=file_id,
                index=idx,
                public_keys={
                    "ek": pub.ek.to_dict(),
                    "n": pub.n,
                    "t": pub.t,
                    "vk": pub.vk,
                },
            )
        )
        secrets.append(
            {
                "index": idx,
                "file_id": file_id,
                "secret": {
                    "ek": secret.ek.to_dict(),
                    "parties": [p.to_dict() for p in secret.parties],
                },
            }
        )
    pkg = BatchFilePackage(
        version=2,
        mode="bte",
        ell=count,
        encryption_model="per_file",
        public_keys={"model": "per_file", "n": n, "t": t},
        files=entries,
        threshold_meta={"n": n, "t": t},
    )
    return pkg, secrets


def per_file_encrypt_bte_profile(
    files: list[tuple[str, bytes]],
    pub: BTEPublic,
    profile_id: str,
) -> BatchFilePackage:
    """Mã hóa từng file dưới public key cố định của profile (MSK đã xóa, không tạo secret mới)."""
    entries: list[EncryptedFileEntry] = []
    count = len(files)
    for idx, (name, data) in enumerate(files, start=1):
        aes_ct, wrap, _ = _encrypt_file_payload(data)
        ct = bte_encrypt(pub.ek, _wrap_to_gt(wrap))
        file_id = f"f{idx}"
        entries.append(
            EncryptedFileEntry(
                filename=name,
                aes_ciphertext=base64.b64encode(aes_ct).decode(),
                be_ciphertext=ct.to_dict(),
                file_id=file_id,
                index=idx,
                public_keys={
                    "ek": pub.ek.to_dict(),
                    "n": pub.n,
                    "t": pub.t,
                    "vk": pub.vk,
                },
            )
        )
    return BatchFilePackage(
        version=2,
        mode="bte",
        ell=count,
        encryption_model="per_file",
        public_keys={"model": "per_file", "n": pub.n, "t": pub.t},
        files=entries,
        threshold_meta={"n": pub.n, "t": pub.t},
        profile_id=profile_id,
    )


def decrypt_files_subset(
    pkg: BatchFilePackage,
    indices: list[int],
    *,
    sbk_map: dict[int, str] | None = None,
    sk_map: dict[int, BEKeys] | None = None,
    bte_shares: dict[int, tuple[list[int], list[str]]] | None = None,
    sbk: str | None = None,
    party_ids: list[int] | None = None,
    share_strings: list[str] | None = None,
    use_robust: bool = False,
) -> list[tuple[str, bytes]]:
    """Giải mã một phần file trong gói. Hỗ trợ per_file và batch (legacy)."""
    if not indices:
        raise ValueError("Chưa chọn file nào để giải mã")
    if is_per_file_package(pkg):
        result: list[tuple[str, bytes]] = []
        for file_index in indices:
            entry = get_file_entry(pkg, file_index)
            if pkg.mode == "be":
                file_sbk = (sbk_map or {}).get(file_index)
                file_sk = (sk_map or {}).get(file_index)
                result.append(decrypt_single_file_be(entry, pkg, sk=file_sk, sbk=file_sbk))
            else:
                ids, shares = (bte_shares or {}).get(file_index, ([], []))
                if len(ids) < (entry.public_keys or pkg.public_keys).get("t", pkg.public_keys.get("t", 1)):
                    raise ValueError(f"File {file_index} chưa đủ share BTE")
                if use_robust:
                    file_result, _ = decrypt_single_file_bte_robust(entry, pkg, ids, shares)
                    result.append(file_result)
                else:
                    result.append(decrypt_single_file_bte(entry, pkg, ids, shares))
        return result
    if pkg.mode == "be":
        decrypted = batch_decrypt_files(pkg, sk=None, sbk=sbk)
    else:
        if not party_ids or not share_strings:
            raise ValueError("Thiếu share BTE")
        decrypted = threshold_decrypt_from_shares(pkg, party_ids, share_strings)
    wanted = {int(i) for i in indices}
    out: list[tuple[str, bytes]] = []
    for i, item in enumerate(decrypted, start=1):
        if i in wanted:
            out.append(item)
    if not out:
        raise ValueError("Không có file nào khớp chỉ số đã chọn")
    return out


def all_batch_ciphertexts(pkg: BatchFilePackage) -> list[BECiphertext]:
    """Gom đủ ell ciphertext (file thật + padding nếu có)."""
    cts = [BECiphertext.from_dict(f.be_ciphertext) for f in pkg.files]
    if pkg.padding_ciphertexts:
        for p in pkg.padding_ciphertexts:
            cts.append(BECiphertext.from_dict(p))
    while len(cts) < pkg.ell:
        if not cts:
            raise ValueError("Goi ma hoa trong — khong co file")
        cts.append(BECiphertext.from_dict(cts[-1].to_dict()))
    if len(cts) != pkg.ell:
        raise ValueError(f"Can {pkg.ell} ciphertext, co {len(cts)} — ma hoa lai tu Buoc Enc")
    return cts


def batch_encrypt_files(
    files: list[tuple[str, bytes]],
    ell: int | None = None,
    ek_pub: BEKeys | None = None,
    ek_sec: BEKeys | None = None,
) -> tuple[BatchFilePackage, BEKeys]:
    n = len(files)
    if n == 0:
        raise ValueError("no files")
    if ell is None:
        ell = n
    if n > ell:
        raise ValueError(f"batch size {ell} < number of files {n}")

    if ek_pub is None or ek_sec is None:
        ek_pub, ek_sec = setup(ell)
    entries: list[EncryptedFileEntry] = []
    padding: list[dict] = []

    for i in range(ell):
        if i < n:
            name, data = files[i]
            aes_ct, wrap, _ = _encrypt_file_payload(data)
            msg = _wrap_to_gt(wrap)
            ct = encrypt(ek_pub, msg)
            entries.append(
                EncryptedFileEntry(
                    filename=name,
                    aes_ciphertext=base64.b64encode(aes_ct).decode(),
                    be_ciphertext=ct.to_dict(),
                )
            )
        else:
            dummy = encrypt(ek_pub, _wrap_to_gt(os.urandom(44)))
            padding.append(dummy.to_dict())

    return (
        BatchFilePackage(
            version=1,
            mode="be",
            ell=ell,
            public_keys={"ek": ek_pub.to_dict()},
            files=entries,
            padding_ciphertexts=padding if padding else None,
        ),
        ek_sec,
    )


def batch_decrypt_files(pkg: BatchFilePackage, sk: BEKeys | None = None, sbk: str | None = None) -> list[tuple[str, bytes]]:
    ek = BEKeys.from_dict(pkg.public_keys["ek"])
    cts = all_batch_ciphertexts(pkg)

    if sbk is None:
        if sk is None:
            raise ValueError("Can sbk hoac secret key")
        sbk = pre_dec(sk, cts)
    if sbk is None:
        raise ValueError("sbk khong hop le hoac secret key sai")

    msgs = decrypt(ek, sbk, cts)
    if msgs is None:
        raise ValueError("Giai ma that bai — sbk khong khop voi goi ma hoa")

    result: list[tuple[str, bytes]] = []
    for i, entry in enumerate(pkg.files):
        wrap = _gt_to_wrap(msgs[i], 44)
        aes_ct = base64.b64decode(entry.aes_ciphertext)
        result.append((entry.filename, _decrypt_file_payload(aes_ct, wrap)))
    return result


def compute_sbk_from_secret(pkg: BatchFilePackage, sk: BEKeys) -> str:
    """PreDec thủ công: secret key + gói mã hóa → sbk."""
    if sk.ell != pkg.ell:
        raise ValueError(f"secret_key ell={sk.ell} khong khop goi ell={pkg.ell} — dung cap key va goi cung phien")
    cts = all_batch_ciphertexts(pkg)
    sbk = pre_dec(sk, cts)
    if sbk is None:
        raise ValueError("PreDec that bai — secret_key khong khop encrypted_batch.json")
    return sbk


def threshold_encrypt_files(
    files: list[tuple[str, bytes]], n: int, t: int, ell: int | None = None
) -> tuple[BatchFilePackage, BTESecretBundle]:
    count = len(files)
    if ell is None:
        ell = count
    pub, secret = threshold_setup(ell, n, t)
    entries: list[EncryptedFileEntry] = []

    for i in range(count):
        name, data = files[i]
        aes_ct, wrap, _ = _encrypt_file_payload(data)
        ct = bte_encrypt(pub.ek, _wrap_to_gt(wrap))
        entries.append(
            EncryptedFileEntry(
                filename=name,
                aes_ciphertext=base64.b64encode(aes_ct).decode(),
                be_ciphertext=ct.to_dict(),
            )
        )

    pkg = BatchFilePackage(
        version=1,
        mode="bte",
        ell=ell,
        public_keys={"ek": pub.ek.to_dict(), "n": pub.n, "t": pub.t, "vk": pub.vk},
        files=entries,
        threshold_meta={"n": n, "t": t},
    )
    return pkg, secret


def threshold_decrypt_files(
    pkg: BatchFilePackage,
    parties: list[tuple[int, object]],
    party_ids: list[int],
) -> list[tuple[str, bytes]]:
    pub = BTEPublic(
        ell=pkg.ell,
        n=pkg.public_keys["n"],
        t=pkg.public_keys["t"],
        ek=BEKeys.from_dict(pkg.public_keys["ek"]),
        vk=pkg.public_keys["vk"],
    )
    cts = all_batch_ciphertexts(pkg)
    shares: list[str] = []
    ids: list[int] = []
    for pid, pkey in parties:
        share = pre_dec_share(pub.ek.ek_sum, pkey, cts)
        if share:
            shares.append(share)
            ids.append(pid)

    sbk = combine_shares(pub.t, ids, shares)
    msgs = threshold_decrypt(pub, sbk, cts)
    if msgs is None:
        raise ValueError("threshold decryption failed")

    result: list[tuple[str, bytes]] = []
    for i, entry in enumerate(pkg.files):
        wrap = _gt_to_wrap(msgs[i], 44)
        aes_ct = base64.b64decode(entry.aes_ciphertext)
        result.append((entry.filename, _decrypt_file_payload(aes_ct, wrap)))
    return result


def threshold_decrypt_from_shares(
    pkg: BatchFilePackage,
    party_ids: list[int],
    share_strings: list[str],
    *,
    use_robust: bool = False,
) -> list[tuple[str, bytes]]:
    """Giải mã BTE khi đã có PreDec share (không cần party secret key)."""
    files, _ = threshold_decrypt_from_shares_robust(pkg, party_ids, share_strings, use_robust=use_robust)
    return files


def threshold_decrypt_from_shares_robust(
    pkg: BatchFilePackage,
    party_ids: list[int],
    share_strings: list[str],
    *,
    use_robust: bool = True,
) -> tuple[list[tuple[str, bytes]], list[int]]:
    pub = BTEPublic(
        ell=pkg.ell,
        n=pkg.public_keys["n"],
        t=pkg.public_keys["t"],
        ek=BEKeys.from_dict(pkg.public_keys["ek"]),
        vk=pkg.public_keys["vk"],
    )
    cts = all_batch_ciphertexts(pkg)
    blamed: list[int] = []
    if use_robust and pub.vk and party_ids and max(party_ids) <= len(pub.vk):
        party_vks = [pub.vk[pid - 1] for pid in party_ids]
        sbk, blamed = combine_robust(pub.t, party_ids, share_strings, party_vks, cts)
        if sbk is None:
            raise ValueError(f"Robust combine thất bại — party bị blame: {blamed or party_ids}")
    else:
        sbk = combine_shares(pub.t, party_ids, share_strings)
    msgs = threshold_decrypt(pub, sbk, cts)
    if msgs is None:
        raise ValueError("threshold decryption failed")

    result: list[tuple[str, bytes]] = []
    for i, entry in enumerate(pkg.files):
        wrap = _gt_to_wrap(msgs[i], 44)
        aes_ct = base64.b64decode(entry.aes_ciphertext)
        result.append((entry.filename, _decrypt_file_payload(aes_ct, wrap)))
    return result, blamed
