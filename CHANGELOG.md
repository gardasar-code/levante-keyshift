# История изменений

Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версии следуют SemVer.
Версии пакета, формата (`format_version`) и ключей KMS независимы.

## [Не выпущено]

### Добавлено

- Формат Wire v1: префикс `4B 53 01 00`, строгий разбор, key commitment.
- `IEnvelopeEncryptor` и `IEnvelopeMigrator`, политики по `purpose`, атомарная смена политики.
- Адаптер Transit для HashiCorp Vault и OpenBao.
- Preview-пакет с тестовыми KMS и контрактными тестами адаптера.
