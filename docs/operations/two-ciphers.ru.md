**Русский** | [English](two-ciphers.md)

# Два слоя с разными шифрами

Запись можно зашифровать дважды: ключами двух KMS и двумя шифрами. Если однажды взломают AES, внутренний слой останется закрытым:
в нём ничего от AES не зависит. Решение описано в
[ADR-019](../architecture/decisions/adr-019-second-data-cipher.ru.md).

Это нужно только для данных, которые должны остаться тайной даже после взлома AES. Такая слабость неизвестна, и большинству систем
хватает одного слоя AES-256-GCM.

## Настройка

1. Создайте во втором KMS ключ Transit другого типа. **Без этого шага второй шифр ничего не защищает:** тот, кто взломает AES,
   развернёт ключ данных внутреннего слоя и прочитает данные.

   ```bash
   vault write transit/keys/profile-inner type=chacha20-poly1305 exportable=false allow_plaintext_backup=false
   ```

   SDK не знает тип ключа Transit и проверить его не может. Проверьте сами: `vault read transit/keys/profile-inner`.

2. Опишите слои двумя политиками. `AlgorithmId` 2 означает ChaCha20-Poly1305:

   ```json
   "Policies": [
     {
       "Purpose": "profile.email",
       "Write": { "ProviderId": "vault-a", "KeyId": "profile-key" }
     },
     {
       "Purpose": "profile.email.inner",
       "Write": { "ProviderId": "openbao-b", "KeyId": "profile-inner", "AlgorithmId": 2 }
     }
   ]
   ```

3. Зашифруйте дважды, расшифровывайте в обратном порядке:

   ```csharp
   var inner = EncryptionContext.Create(tenantId, "profile.email.inner", resourceId);
   var outer = EncryptionContext.Create(tenantId, "profile.email", resourceId);

   var record = await encryptor.EncryptAsync(await encryptor.EncryptAsync(data, inner, ct), outer, ct);

   using var envelope = await encryptor.DecryptAsync(record, outer, ct);
   using var plaintext = await encryptor.DecryptAsync(envelope.Memory, inner, ct);
   ```

Каждый слой добавляет вызов KMS к каждой записи и каждому чтению. Если недоступен любой из двух KMS, запись не прочитать.

## Переход на другой шифр

Алгоритм входит в маршрут, поэтому порядок такой же, как для [другого KMS](migration.ru.md#другой-kms-или-другой-ключ).
В начале добавляется один шаг:

1. Обновите SDK **на всех экземплярах**. Версия `0.1.0-preview.2` и более ранние отклоняют записи с алгоритмом 2 с ошибкой
   `UnsupportedFormat` и не запускаются с такой политикой.
2. Добавьте маршрут с новым `AlgorithmId` в `Read`, затем сделайте его `Write`, а старый оставьте в `Read`.
3. Запустите миграцию. Она расшифрует каждую запись, зашифрует её новым ключом данных и вернёт `Reencrypted`.

Так меняется один слой. Чтобы сменить внутренний слой дважды зашифрованной записи, расшифруйте внешний, перенесите внутренний
контейнер и зашифруйте результат снова.

## От чего это не защищает

- **Доступ к обоим KMS.** Шифры целы, но взломщик входит как хозяин. Разделяйте серверы, токены и администраторов.
- **Украденное хранилище самого KMS.** Vault шифрует его AES-256-GCM, поэтому после взлома AES ключи в нём раскрыты, какого бы типа
  они ни были.
- **Записанный трафик до KMS.** Ключ данных передаётся внутри TLS, а там тоже часто используется AES.
- **Процесс приложения**: он видит открытые данные.

## Пределы

- ChaCha20-Poly1305 не одобрен NIST. Если разрешены только алгоритмы FIPS, оставайтесь на AES.
- Нужна поддержка платформы: Windows 11 или Windows Server 2022 и новее, Linux с OpenSSL 1.1.0 и новее либо macOS. Если шифр там не
  работает, например OpenSSL в режиме FIPS, приложение не запустится (`LKS5216`).
