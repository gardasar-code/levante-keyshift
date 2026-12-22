[Русский](README.ru.md) | **English**

# Reference vectors

| File | Purpose |
|---|---|
| `vector.json` | Current Wire v1 reference: prefix and `key_commitment` |
| `vector.legacy.json` | Vector from the 0.1 set, before the format change. Verifies that AAD, ciphertext and tag are unchanged |

All keys are public and must not be used outside tests. To reproduce from the repository root:

```bash
tmp=$(mktemp -d) && uv venv -q "$tmp/venv" && uv pip install -q -p "$tmp/venv" -r tests/vectors/requirements.txt \
  && "$tmp/venv/bin/python" -m grpc_tools.protoc -Icontracts --python_out="$tmp" contracts/envelope.proto \
  && PYTHONPATH="$tmp" "$tmp/venv/bin/python" tests/vectors/generate_vector.py | diff -u tests/vectors/vector.json -
```

The `iv || ciphertext || tag` format in `wrapped_dek` belongs to the test KMS and is not used anywhere else.
