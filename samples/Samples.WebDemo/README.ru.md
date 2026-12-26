**Русский** | [English](README.md)

# Веб-приложение с PostgreSQL

Небольшой API, который хранит профили с зашифрованным адресом почты. Он показывает, как части из руководств складываются вместе:

| Что | Где |
|---|---|
| Сначала шифрование, затем один SQL-запрос; конверт в `bytea`; идентификатор создаёт приложение | `ProfileService.cs`, `ProfileRepository.cs` |
| Арендатор берётся из данных аутентификации, а не из запроса | `TenantClaim.cs`, `ProfileEndpoints.cs` |
| Фоновый перенос на текущий маршрут записи: пакетами, со сравнением `revision` ([руководство](../../docs/operations/migration.ru.md)) | `ProfileMigrationJob.cs` |
| Ошибка SDK превращается в `503`, если она временная, иначе в `500`, без причины | `KeyshiftExceptionHandler.cs` |
| Проверка доступности KMS ([руководство](../../docs/operations/health.ru.md)) | `KmsHealthCheck.cs` |

## Запуск

Нужны .NET 11 SDK, среда выполнения .NET 10, Docker и [Aspire CLI](https://aspire.dev/get-started/install-cli/). Из корня репозитория:

```bash
dotnet run --project samples/Samples.AppHost
```

Команда запускает Vault, OpenBao, PostgreSQL, консольный пример и это приложение на <http://localhost:5280>. Стенд создаёт двух
арендаторов и записывает случайный токен каждого в файл:

```bash
tokens=samples/Samples.AppHost/.run/web
a="Authorization: Bearer $(cat $tokens/tenant-a.token)"
b="Authorization: Bearer $(cat $tokens/tenant-b.token)"

curl -i -H "$a" --json '{"email":"user@example.invalid"}' localhost:5280/profiles   # 201, идентификатор в Location
id=...                                                                              # подставьте его сюда
curl -i -H "$a" localhost:5280/profiles/$id                                         # 200
curl -i -H "$a" -X PUT --json '{"email":"new@example.invalid"}' localhost:5280/profiles/$id   # 204
curl -i -H "$b" localhost:5280/profiles/$id                                         # 404, арендатор другой
curl -i localhost:5280/health/ready                                                 # Healthy
```

Для `--json` нужен curl 7.82 или новее.

## Перенос записей в OpenBao

Не останавливая стенд, замените `ProviderId` в обоих маршрутах `Write` в `appsettings.json` этого каталога с `vault-a` на `openbao-b`.
Приложение подхватит файл без перезапуска. Новые записи сразу пойдут в OpenBao, а старые фоновая задача перенесёт в течение 30 секунд; в логе
приложения в панели Aspire появится `Migration pass: ... moved`. Записи всё это время читаются.

Задача работает в каждом экземпляре приложения. Это безопасно, но одни и те же вызовы KMS повторяются. `Migration:Enabled` = `false`
выключает её.

## Что изменить для эксплуатации

- **Аутентификация.** `DevelopmentTokenHandler` нужен только стенду, и вне `Development` приложение с ним не запустится. Замените его своим
  поставщиком удостоверений, например через `AddJwtBearer`, и убедитесь, что клиент не может повлиять на утверждение `tenant_id`.
- **HTTPS.** Пример слушает HTTP на localhost.
- **Таблицы.** Создавайте их инструментом миграций и под другой ролью базы данных, а не при запуске.
- **Фоновая задача.** Запускайте её в одном экземпляре или в отдельном процессе со своей ролью KMS
  ([права](../../docs/operations/vault.ru.md#права)).
- **Лимиты.** Очередь вызовов KMS общая для всех арендаторов. Ограничьте число запросов каждого арендатора, например средствами
  ASP.NET Core.
- **Журнал доступа.** Записывайте, кто какой профиль читал: ни SDK, ни KMS пользователя не знают.
- **Readiness.** Проверяется только KMS. Добавьте базу данных и решите, должен ли сбой KMS выводить из балансировки все экземпляры
  ([руководство](../../docs/operations/health.ru.md#когда-kms-недоступен-всем)).
- **`NoCheck`.** Стенд отключает проверку отзыва, потому что его временный CA не публикует ни CRL, ни OCSP. Оставьте значение по умолчанию.
