from __future__ import annotations

import base64
import json
import os
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_rsa_keypair(bits: int = 2048) -> tuple[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return public_pem, private_pem


def public_key_fingerprint(public_pem: str) -> str:
    pub = serialization.load_pem_public_key(public_pem.encode())
    der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return digest.finalize().hex()[:16]


def seal_for_validator(public_pem: str, plaintext: bytes) -> dict[str, str]:
    """Mã hóa hybrid RSA-OAEP + AES-GCM cho payload lớn (party key JSON)."""
    aes_key = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, None)

    public_key = serialization.load_pem_public_key(public_pem.encode())
    wrapped_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {
        "v": "1",
        "alg": "RSA-OAEP-256+AES-GCM",
        "wrapped_key": base64.b64encode(wrapped_key).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
    }


def unseal_with_private_key(private_pem: str, envelope: dict[str, Any]) -> bytes:
    private_key = serialization.load_pem_private_key(private_pem.encode(), password=None)
    wrapped_key = base64.b64decode(envelope["wrapped_key"])
    nonce = base64.b64decode(envelope["nonce"])
    ciphertext = base64.b64decode(envelope["ciphertext"])

    aes_key = private_key.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return AESGCM(aes_key).decrypt(nonce, ciphertext, None)


def seal_json_for_validator(public_pem: str, payload: dict) -> str:
    return json.dumps(seal_for_validator(public_pem, json.dumps(payload).encode()))


def unseal_json_with_private_key(private_pem: str, envelope_json: str) -> dict:
    envelope = json.loads(envelope_json)
    raw = unseal_with_private_key(private_pem, envelope)
    return json.loads(raw.decode())
