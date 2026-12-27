"""Public deterministic vectors of the search index. The key must not be used in applications. Needs only the standard library."""
import hashlib
import hmac
import json
import struct
import uuid

key = bytes(range(0x80, 0xA0))


def lp(data):
    return struct.pack(">I", len(data)) + data


samples = []
for tenant, purpose, value in (
    ("00112233-4455-6677-8899-aabbccddeeff", "profile.email", "user@example.invalid"),
    ("00112233-4455-6677-8899-aabbccddeeff", "profile.ñame", "Łucja Ñandú"),
    ("ffeeddcc-bbaa-9988-7766-554433221100", "profile.email", "user@example.invalid"),
    ("00112233-4455-6677-8899-aabbccddeeff", "profile.email", ""),
):
    data = value.encode("utf-8")
    digest = hashlib.sha256(b"LKS1-index" + uuid.UUID(tenant).bytes + lp(purpose.encode("utf-8")) + lp(data)).digest()
    index = hmac.new(key, digest, hashlib.sha256).digest()
    samples.append(dict(tenantId=tenant, purpose=purpose, valueHex=data.hex(), digestHex=digest.hex(), indexHex=index.hex()))

print(json.dumps(dict(keyHex=key.hex(), samples=samples), indent=2))
