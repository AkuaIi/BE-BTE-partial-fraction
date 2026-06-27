"""Quick sanity test for batch encryption core."""

from py_ecc.optimized_bls12_381 import FQ12

from core.batch_encryption import decrypt, encrypt, pre_dec, setup
from core.pairing_group import fq12_from_coeffs, serialize_gt


def test_be_roundtrip(ell: int = 3):
    ek_pub, ek_sec = setup(ell)
    messages = [fq12_from_coeffs([(i + 1) * 12345 + j for j in range(12)]) for i in range(ell)]
    cts = [encrypt(ek_pub, m) for m in messages]
    sbk = pre_dec(ek_sec, cts)
    assert sbk is not None, "pre_dec failed"
    recovered = decrypt(ek_pub, sbk, cts)
    assert recovered is not None, "decrypt failed"
    for i, (a, b) in enumerate(zip(messages, recovered)):
        assert a == b, f"message {i} mismatch"
    print(f"BE roundtrip OK (ell={ell})")


if __name__ == "__main__":
    test_be_roundtrip(2)
    test_be_roundtrip(3)
  