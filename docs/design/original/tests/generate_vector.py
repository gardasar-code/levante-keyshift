"""Public deterministic fixtures only. Never reuse these keys or nonces in an application."""
import base64, json, struct, uuid
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from envelope_pb2 import Envelope

def lp(s):
    b = s.encode("utf-8")
    return struct.pack(">I", len(b)) + b

tenant = uuid.UUID("00112233-4455-6677-8899-aabbccddeeff")
purpose, resource = "profile.email", "obj-ñ-42"
aad = b"LKS1" + struct.pack(">II", 1, 1) + tenant.bytes + lp(purpose) + lp(resource)
data = b"user@example.invalid"
key = bytes(range(32))
nonce = bytes(range(12))
sealed = AESGCM(key).encrypt(nonce, data, aad)
samples = []
for i in (1, 2):
    kek = bytes([0x40+i]) * 32
    iv = bytes([0x60+i]) * 12
    wrapped = iv + AESGCM(kek).encrypt(iv, key, b"")
    env = Envelope(format_version=1, algorithm_id=1, provider_id=f"fixture-{i}",
        key_id="test-key", wrapped_dek=wrapped, nonce=nonce, ciphertext=sealed[:-16], tag=sealed[-16:])
    wire = env.SerializeToString(deterministic=True)
    parsed = Envelope.FromString(wire)
    w = parsed.wrapped_dek
    dek = AESGCM(kek).decrypt(w[:12], w[12:], b"")
    assert AESGCM(dek).decrypt(parsed.nonce, parsed.ciphertext+parsed.tag, aad) == data
    samples.append(dict(kekHex=kek.hex(), providerId=env.provider_id,
        envelopeBase64=base64.b64encode(wire).decode("ascii")))
print(json.dumps(dict(tenantId=str(tenant), purpose=purpose, resourceId=resource, aadHex=aad.hex(),
    plaintextHex=data.hex(), dekHex=key.hex(), nonceHex=nonce.hex(), ciphertextHex=sealed[:-16].hex(),
    tagHex=sealed[-16:].hex(), samples=samples), indent=2))
