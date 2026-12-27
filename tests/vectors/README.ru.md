**Русский** | [English](README.md)

# Эталонные векторы

| Файл | Назначение |
|---|---|
| `vector.json` | Текущий эталон Wire v1: префикс и `key_commitment` |
| `vector.chacha20.json` | Та же запись с алгоритмом 2, ChaCha20-Poly1305 |
| `vector.legacy.json` | Вектор комплекта 0.1 до изменения формата. Проверяет неизменность AAD, шифротекста и тега |
| `vector.search-index.json` | Поисковый индекс: вход KMS и результат. Его создаёт `python3 tests/vectors/generate_search_index.py`, хватает стандартной библиотеки |

Все ключи публичные и запрещены вне тестов. Воспроизведение из корня репозитория:

```bash
tmp=$(mktemp -d) && uv venv -q "$tmp/venv" && uv pip install -q -p "$tmp/venv" -r tests/vectors/requirements.txt \
  && "$tmp/venv/bin/python" -m grpc_tools.protoc -Icontracts --python_out="$tmp" contracts/envelope.proto \
  && PYTHONPATH="$tmp" "$tmp/venv/bin/python" tests/vectors/generate_vector.py | diff -u tests/vectors/vector.json -
```

Для `vector.chacha20.json` добавьте аргумент `2` после `generate_vector.py`.

Формат `iv || ciphertext || tag` в `wrapped_dek` принадлежит тестовому KMS и нигде больше не применяется.
