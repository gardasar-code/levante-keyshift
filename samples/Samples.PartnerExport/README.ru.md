**Русский** | [English](README.md)

# Выгрузка для партнёра

Расшифровывает записи и шифрует их для партнёра без доступа к вашему KMS оригинальным [age](https://age-encryption.org) с гибридным ключом.
Открытые данные не попадают на диск. Когда это нужно и что делает партнёр:
[«Передача данных партнёру»](../../docs/operations/exchange.ru.md).

## Запуск

Нужны SDK .NET 11 и среда выполнения .NET 10. Скрипт скачивает `age` 1.4.0 для Linux x64, Windows x64 (Git Bash) или macOS arm64 и сверяет
его SHA-256. Из корня репозитория:

```bash
work=$(mktemp -d)
tools=$(build/age.sh "$work")
"$tools/age-keygen" -pq -o "$work/key.txt"
"$tools/age-keygen" -y "$work/key.txt" > "$work/partner.txt"
hash() { if command -v sha256sum > /dev/null; then sha256sum; else shasum -a 256; fi | cut -d' ' -f1; }
age=$(ls "$tools"/age "$tools"/age.exe 2> /dev/null | head -1)
dotnet run --project samples/Samples.PartnerExport -- \
  "$age" "$(hash < "$age")" "$work/partner.txt" "$(tr -d '\r\n' < "$work/partner.txt" | hash)" "$work/export.age"
"$tools/age" -d -i "$work/key.txt" "$work/export.age" | tar -tf -
```

Демо создаёт три записи с KMS в памяти. В своём приложении замените `ReadRecordsAsync` в `Program.cs` запросом, который читает хранилище
построчно, а оба хеша держите в настройках: здесь они вычислены из файлов, только чтобы показать формат.

## Как это работает

| Файл | Что делает |
|---|---|
| `AgeProgram.cs` | Сверяет `age` с закреплённым хешем и запускает его. В аргументах только открытый ключ |
| `PartnerRecipient.cs` | Принимает один ключ `age1pq1` с подтверждённым отпечатком и ничего больше |
| `PartnerExporter.cs` | Расшифровывает запись, передаёт её в `age`, обнуляет, берёт следующую. Последний файл архива — манифест |

После любого сбоя (повреждённая запись, ошибка хранилища, отмена, остановка `age`) процесс завершается раньше, чем закроется его ввод,
временный файл удаляется, и под итоговым именем ничего не появляется. Если завершили само приложение, может остаться файл `*.part`. Он
зашифрован и неполон: удалите его.

Не обнуляются буферы записи tar и канала, а также память `age`.

## Тесты

`tests/Tests.Samples/PartnerExportTests.cs` запускает оригинальный `age`. Без него тесты пропускаются, а на GitHub не проходят:

```bash
KEYSHIFT_AGE=$(build/age.sh "$(mktemp -d)") dotnet test --project tests/Tests.Samples
```
