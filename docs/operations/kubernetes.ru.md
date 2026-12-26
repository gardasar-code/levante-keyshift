**Русский** | [English](kubernetes.md)

# Kubernetes с Vault Agent

Vault Agent работает в одном поде с приложением. Он входит в Vault с токеном сервисного аккаунта Kubernetes и пишет токен Vault в
том в памяти. Приложение читает токен оттуда, а токен сервисного аккаунта не видит.

Полный пример лежит в [`samples/Kubernetes`](../../samples/Kubernetes/manifests/deployment.yaml). Здесь объяснены его части.
Перед использованием замените:

- образ приложения в `deployment.yaml`;
- адрес Vault и в `agent-config.yaml`, и в `deployment.yaml`;
- роль, сервисный аккаунт и пространство имён, если у вас они называются иначе;
- сертификат CA в ConfigMap `vault-ca`.

## Vault

Ключ и политика те же, что в [настройке Vault и OpenBao](vault.ru.md). Политика лежит в
`samples/Kubernetes/vault/policy.hcl`. Вход:

```bash
vault policy write keyshift-demo policy.hcl
vault auth enable kubernetes
vault write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc
vault write auth/kubernetes/role/keyshift-demo \
  bound_service_account_names=keyshift-demo \
  bound_service_account_namespaces=keyshift-demo \
  audience=vault \
  token_policies=keyshift-demo \
  token_ttl=10m \
  token_max_ttl=1h
```

- Такая настройка подходит для Vault в том же кластере. Его собственному сервисному аккаунту нужна кластерная роль
  `system:auth-delegator`: Vault спрашивает у кластера, действителен ли токен приложения. Vault вне кластера не проверялся.
- В роли названы один сервисный аккаунт, одно пространство имён и одна аудитория. Любой другой токен получает 403.
- `token_ttl` делайте коротким. Если токен Vault отозвать досрочно, Agent заметит это, только когда после последнего продления
  пройдёт около трёх четвертей `token_ttl`. До этого приложение получает `KeyUnavailable`: при `10m` примерно до 8 минут. При `3m`
  мы намерили около 2 минут.
- Токен Vault живёт дольше пода. Чтобы закрыть доступ сразу, отзовите токен в Vault, а перед этим удалите роль, иначе работающий
  Agent войдёт снова.
- Vault добавляет к токену и свою политику `default`. По ней Agent продлевает токен.

## Под

Agent — это sidecar: init-контейнер с `restartPolicy: Always`. Такие контейнеры включены по умолчанию начиная с Kubernetes 1.29. Agent
запускается раньше приложения и останавливается после него. Приложение запускается, только когда токен записан:

```yaml
initContainers:
  - name: vault-agent
    image: hashicorp/vault:2.2.3
    restartPolicy: Always
    command: ["vault", "agent", "-config=/etc/vault-agent/agent.hcl"]
    startupProbe:
      exec:
        command: ["test", "-s", "/run/keyshift/token"]
      periodSeconds: 1
      failureThreshold: 60
```

### Токен сервисного аккаунта

Автоматическое монтирование выключено (`automountServiceAccountToken: false`). Отдельный токен выпускается для аудитории `vault` на 10
минут, и монтирует его только контейнер Agent. Kubelet вовремя заменяет файл, а Agent перечитывает его при каждом входе:

```yaml
volumes:
  - name: service-account-token
    projected:
      sources:
        - serviceAccountToken:
            path: token
            audience: vault
            expirationSeconds: 600
```

### Токен Vault

```yaml
volumes:
  - name: vault-token
    emptyDir:
      medium: Memory
      sizeLimit: 1Mi
```

Том находится в памяти, поэтому токен не попадает на диск узла. Приложение монтирует его с `readOnly: true`.

Agent и приложение работают от разных пользователей, а права файла — `0640`. Поэтому приложение читает его через общую группу:

```yaml
securityContext:
  fsGroup: 2000          # у пода: оба контейнера входят в эту группу
# у контейнера Agent
  runAsUser: 100
  runAsGroup: 2000       # группа файла с токеном
```

**Группой файла должна быть `fsGroup`.** Agent отдаёт файл своей основной группе, хотя том принадлежит `fsGroup`. С `runAsGroup: 1000`
владелец и группа файла были `100:1000`, и приложение не могло прочитать токен: `ProviderUnavailable`. Если нужна другая основная
группа, задайте `group = 2000` рядом с `mode` в sink Agent.

### Сертификат CA

CA не секрет, поэтому он лежит в ConfigMap. Его монтируют и Agent, и приложение:

```bash
kubectl -n keyshift-demo create configmap vault-ca --from-file=ca.crt
```

SDK читает этот файл один раз при запуске. Перед заменой CA положите в ConfigMap оба сертификата, старый и новый, и перезапустите
поды: `kubectl rollout restart`.

SDK по умолчанию проверяет отзыв, поэтому ваш CA должен публиковать CRL или OCSP, а под — иметь к ним доступ. Иначе каждая операция
завершится ошибкой `ProviderUnavailable`. Если CA их не публикует, задайте `Providers__vault-a__CertificateRevocationMode` со значением
`NoCheck`. Цена: приложение примет отозванный сертификат, пока не истечёт его срок ([TLS](vault.ru.md#tls)).

Эта настройка относится только к SDK. Agent не проверяет CRL: он отправил токен сервисного аккаунта серверу с отозванным сертификатом.

### Ограничения

Оба контейнера работают без root, с файловой системой только для чтения, без capabilities и повышения привилегий, с профилем
seccomp `RuntimeDefault`. У пространства имён есть метка `pod-security.kubernetes.io/enforce: restricted`: кластер отклонит под,
который просит больше.

Проверки готовности в примере нет. Настоящему сервису нужна своя: [Проверка доступности KMS](health.ru.md).

## Если что-то не так

| Причина | Что видно |
|---|---|
| Неверная роль, сервисный аккаунт, пространство имён или аудитория | Под остаётся в `Init:0/1` или `PodInitializing`, приложение не запускается. Причина в журнале `vault-agent`: `invalid role name` с кодом 400 или `Code: 403`. Через 60 секунд проба перезапускает Agent, дальше паузы между перезапусками растут до минут. Устранив причину, удалите под |
| Нет политики или неверное имя ключа | Приложение запускается, каждая операция завершается ошибкой `LKS3001 KeyUnavailable` |
| Нет ConfigMap с CA | Под остаётся в `Init:0/1`, событие `FailedMount` |
| Неверный `CaCertificateFile` | Приложение останавливается при запуске с `LKS5406` |
| Неверный `TokenFile` или нет права его читать | Приложение запускается, каждая операция завершается ошибкой `LKS3002 ProviderUnavailable` |
| Токен Vault отозван | `LKS3001 KeyUnavailable`, пока Agent не войдёт заново, затем операции выполняются без перезапуска |
| Agent не может войти снова, пока под работает | `LKS3001 KeyUnavailable` после истечения токена. Agent повторяет вход с растущими паузами, не дольше `max_backoff`: 30 секунд в примере, 5 минут по умолчанию. Работа восстановится сама; `kubectl rollout restart` выполняет вход сразу |

```bash
kubectl -n keyshift-demo logs deployment/keyshift-demo -c vault-agent
```

## Что проверено

`samples/Kubernetes/try.sh` создаёт временный кластер [kind](https://kind.sigs.k8s.io) с тестовым сервером, применяет манифесты,
проверяет их и удаляет кластер. Нужны Docker, kind, kubectl, OpenSSL и .NET SDK, `~/.kube/config` не используется. С аргументом
`openbao` он делает то же самое с OpenBao: отличается только образ, потому что в образе OpenBao тоже есть команда `vault`. Скрипт добавляет
`NoCheck`: его тестовый CA не публикует ни CRL, ни OCSP.

| Компонент | Версия |
|---|---|
| kind | 0.33.0 |
| Kubernetes | 1.37.0, arm64 |
| HashiCorp Vault, сервер и Agent | 2.2.3 |
| OpenBao, сервер и Agent | 2.7.4 |
| .NET в образе приложения | 10.0.16 |

Проверено 26 декабря 2026 года с обоими серверами:

- Приложение шифрует и расшифровывает. В Transit токену Vault разрешены только `encrypt` и `decrypt` на
  одном ключе. Ещё у него есть политика `default`.
- С `token_max_ttl=60s` токен заменился, а старый истёк. Ни одна операция не завершилась ошибкой, ни один контейнер не
  перезапускался.
- В контейнере приложения нет токена сервисного аккаунта, и писать в том с токеном оно не может.
- Вход с другой аудиторией, другим пространством имён или другим сервисным аккаунтом отклоняется. Приложение в поде с другим
  сервисным аккаунтом не запускается.

Вручную, с Vault 2.2.2 и OpenBao 2.7.4: `group` в sink, отсутствие политики, неверное имя ключа, досрочный отзыв, удаление роли на 4 минуты при
работающем поде, Agent и отозванный сертификат. Только с Vault:

- Остальные строки таблицы ошибок.
- Проверка отзыва по CRL с файловой системой только для чтения: действительный сертификат принимается, отозванный или с недоступным
  CRL отклоняется.
- Под проработал 14 минут: kubelet заменил токен сервисного аккаунта, который живёт 10 минут, и Agent продолжал входить.

**Не проверено:** OCSP в поде, замена CA, управляемые кластеры (EKS, GKE, AKS), OpenShift, узлы x64 и
Windows, Vault вне кластера, пространства имён Vault Enterprise, сетевые политики, Vault Agent Injector, Vault Secrets Operator.
