from __future__ import annotations

import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import load_der_public_key


def rsa_oaep_encrypt_b64(*, public_key_spki_b64: str, plaintext: bytes) -> str:
    """Encrypt bytes using RSA-OAEP(SHA256) and return base64 ciphertext.

    public_key_spki_b64 must be a base64-encoded DER SPKI (matches WebCrypto exportKey('spki')).
    """
    der = base64.b64decode(public_key_spki_b64)
    pub = load_der_public_key(der)
    ct = pub.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return base64.b64encode(ct).decode("utf-8")
