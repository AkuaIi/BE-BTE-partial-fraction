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

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "aes_ciphertext": self.aes_ciphertext,
            "be_ciphertext": self.be_ciphertext,
        }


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

    def to_dict(self) -> dict:
        d = {
            "version": self.version,
            "mode": self.mode,
            "ell": self.ell,
            "public_keys": self.public_keys,
            "files": [f.to_dict() for f in self.files],
            "file_count": len(self.files),
        }
        if self.padding_ciphertexts:
            d["padding_ciphertexts"] = self.padding_ciphertexts
        if self.sbk:
            d["sbk"] = self.sbk
        if self.threshold_meta:
            d["threshold_meta"] = self.threshold_meta
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "BatchFilePackage":
        return cls(
            version=d.get("version", 1),
            mode=d["mode"],
            ell=d["ell"],
            public_keys=d["public_keys"],
            files=[EncryptedFileEntry(f["filename"], f["aes_ciphertext"], f["be_ciphertext"]) for f in d["files"]],
            sbk=d.get("sbk"),
            threshold_meta=d.get("threshold_meta"),
            padding_ciphertexts=d.get("padding_ciphertexts"),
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
) -> list[tuple[str, bytes]]:
    """Giải mã BTE khi đã có PreDec share (không cần party secret key)."""
    pub = BTEPublic(
        ell=pkg.ell,
        n=pkg.public_keys["n"],
        t=pkg.public_keys["t"],
        ek=BEKeys.from_dict(pkg.public_keys["ek"]),
        vk=pkg.public_keys["vk"],
    )
    cts = all_batch_ciphertexts(pkg)
    sbk = combine_shares(pub.t, party_ids, share_strings)
    msgs = threshold_decrypt(pub, sbk, cts)
    if msgs is None:
        raise ValueError("threshold decryption failed")

    result: list[tuple[str, bytes]] = []
    for i, entry in enumerate(pkg.files):
        wrap = _gt_to_wrap(msgs[i], 44)
        aes_ct = base64.b64decode(entry.aes_ciphertext)
        result.append((entry.filename, _decrypt_file_payload(aes_ct, wrap)))
    return result
