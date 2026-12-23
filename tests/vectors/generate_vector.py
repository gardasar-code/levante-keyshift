"""Public deterministic test vectors. These keys and nonces must not be used in applications.

The only argument is the number of the data algorithm: 1 (default) or 2."""
import base64
import hashlib
import hmac
import json
import struct
import sys
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from envelope_pb2 import Envelope

PREFIX = bytes([0x4B, 0x53, 0x01, 0x00])
algorithm = int(sys.argv[1]) if len(sys.argv) > 1 else 1
Cipher = {1: AESGCM, 2: ChaCha20Poly1305}[algorithm]


def lp(text):
    data = text.encode("utf-8")
    return struct.pack(">I", len(data)) + data


tenant = uuid.UUID("00112233-4455-6677-8899-aabbccddeeff")
purpose, resource = "profile.email", "obj-ñ-42"
aad = b"LKS1" + struct.pack(">II", 1, algorithm) + tenant.bytes + lp(purpose) + lp(resource)
data = b"user@example.invalid"
key = bytes(range(32))
nonce = bytes(range(12))
sealed = Cipher(key).encrypt(nonce, data, aad)
commitment = hmac.new(key, b"LKS1-commit" + aad, hashlib.sha256).digest()

samples = []
for i in (1, 2):
    kek = bytes([0x40 + i]) * 32
    iv = bytes([0x60 + i]) * 12
    wrapped = iv + AESGCM(kek).encrypt(iv, key, b"")
    envelope = Envelope(
        format_version=1, algorithm_id=algorithm, provider_id=f"fixture-{i}", key_id="test-key", wrapped_dek=wrapped,
        nonce=nonce, ciphertext=sealed[:-16], tag=sealed[-16:], key_commitment=commitment)
    wire = PREFIX + envelope.SerializeToString(deterministic=True)

    parsed = Envelope.FromString(wire[len(PREFIX):])
    w = parsed.wrapped_dek
    dek = AESGCM(kek).decrypt(w[:12], w[12:], b"")
    assert Cipher(dek).decrypt(parsed.nonce, parsed.ciphertext + parsed.tag, aad) == data
    samples.append(dict(kekHex=kek.hex(), providerId=envelope.provider_id,
                        envelopeBase64=base64.b64encode(wire).decode("ascii")))

print(json.dumps(dict(
    tenantId=str(tenant), purpose=purpose, resourceId=resource, aadHex=aad.hex(), plaintextHex=data.hex(),
    dekHex=key.hex(), nonceHex=nonce.hex(), ciphertextHex=sealed[:-16].hex(), tagHex=sealed[-16:].hex(),
    commitmentHex=commitment.hex(), samples=samples), indent=2))
