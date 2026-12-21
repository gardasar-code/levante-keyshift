# Участие в разработке

Нужны .NET SDK 10 и, для интеграционных тестов, Docker и [Aspire CLI](https://aspire.dev/get-started/install-cli/).

```bash
dotnet restore Levante.Keyshift.slnx
dotnet build Levante.Keyshift.slnx -c Release
dotnet test --solution Levante.Keyshift.Tests.slnf -c Release   # быстрые, без Docker
dotnet test --project tests/Tests.Aspire -c Release             # Vault и OpenBao в контейнерах
dotnet pack Levante.Keyshift.slnx -c Release -o artifacts
dotnet test --project tests/Tests.Package -c Release            # установка из artifacts
```

## Правила

- Идентификаторы английские, документация, комментарии, сообщения исключений и коммиты русские.
- Предупреждения — ошибки. Перед коммитом выполните `dotnet format Levante.Keyshift.slnx`.
- Версии пакетов задаются только в `Directory.Packages.props`.
- Изменение публичного API отражается в `PublicAPI.Unshipped.txt`.
- Изменение Wire v1 или AAD запрещено: нужна новая версия формата и ADR.
- Новый провайдер обязан проходить `KeyWrappingProviderContract` из `Levante.Keyshift.Testing`.
- Тесты: xUnit v3, имена `Should_X_When_Y`, отдельный проект на каждый пакет и вид тестов.
- Ключи и токены в тестах создаются на время прогона. Исключение — публичные ключи `tests/vectors`.
