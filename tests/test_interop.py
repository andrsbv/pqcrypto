"""Check wire compatibility with a separate implementation (OpenSSL).

With pqcrypto installed, run:
    pip install pytest "cryptography>=50"
    pytest tests/test_interop.py -v
"""

from hmac import compare_digest

import pytest

from pqcrypto import InvalidSignatureError
from pqcrypto.kem import ml_kem_768, ml_kem_1024
from pqcrypto.sign import ml_dsa_44, ml_dsa_65, ml_dsa_87

pytest.importorskip("cryptography", minversion="50")
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem


def _generate(private_key):
    try:
        return private_key.generate()
    except UnsupportedAlgorithm:
        pytest.skip(f"OpenSSL does not support {private_key.__name__}")


@pytest.mark.parametrize(
    "kem,private_key,public_key",
    [
        (ml_kem_768, mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey),
        (ml_kem_1024, mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey),
    ],
    ids=["ML-KEM-768", "ML-KEM-1024"],
)
def test_ml_kem_interop(kem, private_key, public_key):
    recipient = _generate(private_key)
    ct, shared = kem.encaps(recipient.public_key().public_bytes_raw())
    assert compare_digest(recipient.decapsulate(ct), shared)

    # cryptography returns the shared secret first, pqcrypto the ciphertext.
    pk, sk = kem.keygen()
    shared, ct = public_key.from_public_bytes(pk).encapsulate()
    assert compare_digest(kem.decaps(sk, ct), shared)


@pytest.mark.parametrize(
    "dsa,private_key,public_key",
    [
        (ml_dsa_44, mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
        (ml_dsa_65, mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
        (ml_dsa_87, mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
    ],
    ids=["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
)
@pytest.mark.parametrize(
    "context",
    # 253 bytes is the longest context supported by pqcrypto 1.0.0 (#24).
    [None, b"release-manifest", b"\x00" + b"\xff" * 252],
    ids=["default", "manifest", "binary-253"],
)
def test_ml_dsa_interop(dsa, private_key, public_key, context):
    message = b"release\x00v1"
    other = context[:-1] + b"!" if context else b"!"
    signer = _generate(private_key)
    pk = signer.public_key().public_bytes_raw()
    signature = signer.sign(message, context)
    assert dsa.verify(pk, message, signature, context) is None
    with pytest.raises(InvalidSignatureError):
        dsa.verify(pk, message, signature, other)

    pk, sk = dsa.keygen()
    signature = dsa.sign(sk, message, context)
    verifier = public_key.from_public_bytes(pk)
    verifier.verify(signature, message, context)
    with pytest.raises(InvalidSignature):
        verifier.verify(signature, message, other)
