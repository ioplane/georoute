---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# Справочник control plane API

Справочник предназначен для разработчиков, которые реализуют control plane API `georoute`, и для авторов его клиентов. Он определяет каждую операцию, заголовок, предел, статус и роль API. Используйте его, чтобы реализовать сервер или клиент по контракту.

> **Доступность:** HTTP/REST реализован и по умолчанию отключён. Для `--control-plane-http-addr` укажите адрес loopback, например `127.0.0.1:9443`. Сервер gRPC (#55) и `grctl` (#60) остаются в плане.

Задайте положительный `--refresh-interval`, `--control-plane-state-dir`, `--control-plane-audience`, `--control-plane-tls-cert` и `--control-plane-tls-key`. При первом запуске укажите `--control-plane-bootstrap-keys`. Для обязательной проверки сертификатов клиентов укажите `--control-plane-client-ca`. Размещайте ключи автоматизации в `--control-plane-secrets-dir`.

[ADR-0007](../adr/0007-control-plane-api-contract.md) объясняет причины контракта. Слова «должен», «не должен» и «может» имеют нормативный смысл.

## Файлы контракта

| Файл | Содержимое |
|---|---|
| [control_plane.proto](../../../api/proto/georoute/v1/control_plane.proto) | Сервис `georoute.v1.ControlPlaneService` со всеми методами |
| [types.proto](../../../api/proto/georoute/v1/types.proto) | Общие enum, причины ошибок и ключ circuit breaker |
| [run.proto](../../../api/proto/georoute/v1/run.proto) | Работоспособность, состояние, запуски, префиксы и цели |
| [breaker.proto](../../../api/proto/georoute/v1/breaker.proto) | Baseline, решения и запросы на override |
| [auth.proto](../../../api/proto/georoute/v1/auth.proto) | Principal и ключи |
| [audit.proto](../../../api/proto/georoute/v1/audit.proto) | Записи аудита |
| [event.proto](../../../api/proto/georoute/v1/event.proto) | События серверного потока |
| [buf.yaml](../../../api/proto/buf.yaml) | Правила lint и совместимости |
| [georoute.yaml](../../../api/openapi/georoute.yaml) | Документ OpenAPI 3.2.1 для HTTP/REST |

Файлы Protobuf — источник истины. Если два файла расходятся, реализацию нельзя выпускать, пока сопровождающие не устранят расхождение.

## Границы доверия

SVG показывает пять зон, от Zone C0 до Zone C4:

- **Zone C0:** операторы с `grctl` и задания автоматизации.
- **Zone C1:** защита транспорта с TLS 1.3, необязательным взаимным TLS (mTLS), локальным Unix domain socket (UDS) и пределами нагрузки.
- **Zone C2:** подписанный запрос, защита от повтора, управление доступом на основе ролей (RBAC), разделение обязанностей (SoD) и идемпотентность.
- **Zone C3:** интерфейс `Operations` между `internal/controlplane` и `internal/app`.
- **Zone C4:** блокировки, circuit breaker, `commitPair` и транзакции целей.

![Границы доверия control plane API georoute](../../assets/control-plane-trust-boundaries.svg)

## Транспорты

| Транспорт | Пример адреса | `wire_protocol` | Операции |
|---|---|---|---|
| gRPC поверх TLS | `grpcs://192.0.2.10:8443` | `grpc-protobuf` | Все |
| HTTP/REST поверх TLS | `https://[2001:db8::10]:8444` | `http-json` | Все унарные операции |
| gRPC через UDS | `unix:///run/georoute/control.sock` | `grpc-protobuf` | Все |

- Сервер должен задавать `wire_protocol` по транспорту. Значение `local` предназначено только для [локальных событий узла](#записи-аудита). Сервер никогда не должен принимать его из запроса.
- Сервер должен задать `MinVersion` и `MaxVersion` равными `tls.VersionTLS13`. Он не должен принимать ранние данные или открытый текст.
- Если оператор настроил CA клиентов, сервер должен требовать и проверять сертификат клиента.
- Сокет должен иметь права `0660` или `0600`. Сервер должен проверять учётные данные процесса для каждого соединения.
- Сертификат клиента и учётные данные процесса никогда не заменяют подпись запроса.
- Сервер не должен отправлять перенаправления.

## Обработка запроса

Сервер должен выполнять проверки в этом порядке. Неудачная проверка останавливает запрос.

```mermaid
sequenceDiagram
    participant C as Клиент
    participant T as Защита транспорта
    participant P as Аутентификация и политика
    participant S as Хранилище состояния
    participant A as internal/app
    C->>T: Запрос через TLS 1.3 или UDS
    T->>T: Проверить пределы соединений, частоты, заголовков и тела
    T->>P: Полученные байты и заголовки
    P->>P: Отклонить повторные, отсутствующие или неверные заголовки
    P->>P: Вычислить хеш тела и собрать канонический запрос
    P->>P: Проверить ключ, схему, окно времени и подпись
    P->>S: Атомарно зарегистрировать идентификатор ключа и nonce
    P->>P: Декодировать и проверить типизированный запрос
    P->>P: Проверить RBAC и SoD
    alt Отказ
        P->>S: Добавить отказ в журнал аудита
        P->>C: 403 или PermissionDenied
    else Чтение
        P->>A: Вызвать Operations
        A->>C: Результат
    else Новая мутация
        P->>S: Создать запись идемпотентности и запись аудита
        P->>A: Вызвать Operations
        A->>S: Сохранить результат
        S->>C: Результат
    else Завершённая мутация, тот же запрос
        S->>C: Сохранённый ответ
    else Конфликт
        P->>C: 409, Aborted или FailedPrecondition
    end
```

- Сервер проверяет состояние объекта, например `pending`, только после чтения записи идемпотентности. Поэтому повтор завершённого одобрения возвращает сохранённый ответ.
- Неизвестный ключ, отозванный ключ и неверная подпись должны давать одинаковый ответ с причиной `AUTHENTICATION_FAILED`.
- Ошибка аутентификации увеличивает метрику. Она не создаёт запись аудита, потому что анонимный клиент мог бы заполнить журнал.

## Операции

«Каждая роль» означает `viewer`, `operator`, `approver`, `auditor` и `key-admin`. Полное имя метода — `georoute.v1.ControlPlaneService.<METHOD>`.

| Метод | HTTP/REST | Команда `grctl` | Роли | Мутация |
|---|---|---|---|---|
| `GetHealth` | `GET /v1/health` | `health` | Каждая роль | Нет |
| `GetStatus` | `GET /v1/status` | `status` | Каждая роль | Нет |
| `GetPrincipal` | `GET /v1/auth/whoami` | `auth whoami`, `auth test` | Каждая роль | Нет |
| `StartRun` | `POST /v1/runs` | `run` | `operator` | Да |
| `GetRun` | `GET /v1/runs/{run_id}` | `run --wait` | `operator` | Нет |
| `ListPrefixes` | `GET /v1/prefixes` | `prefixes` | Каждая роль | Нет |
| `ListBreakerBaselines` | `GET /v1/breaker/baselines` | `breaker list` | Каждая роль | Нет |
| `GetBreakerBaseline` | `GET /v1/breaker/baselines/{country}/{target}/{instance}/{family}/{policy}` | `breaker show` | Каждая роль | Нет |
| `ListBreakerRequests` | `GET /v1/breaker/requests` | Нет | `operator`, `approver` | Нет |
| `RequestBreakerOverride` | `POST /v1/breaker/overrides` | `breaker request-override` | `operator` | Да |
| `GetBreakerOverride` | `GET /v1/breaker/overrides/{request_id}` | Нет | `operator`, `approver` | Нет |
| `ApproveBreakerOverride` | `POST /v1/breaker/overrides/{request_id}/approve` | `breaker approve-override` | `approver` | Да, SoD |
| `RejectBreakerOverride` | `POST /v1/breaker/overrides/{request_id}/reject` | Нет | `approver` | Да |
| `ListTargets` | `GET /v1/targets` | `targets list` | Каждая роль | Нет |
| `GetTarget` | `GET /v1/targets/{target_id}` | `targets show` | Каждая роль | Нет |
| `ListAuditRecords` | `GET /v1/audit` | `audit` | `auditor` | Нет |
| `ListKeys` | `GET /v1/keys` | `keys list` | `auditor`, `key-admin` | Нет |
| `RequestKey` | `POST /v1/keys` | `keys request-add` | `key-admin` | Да |
| `GetKeyRequest` | `GET /v1/key-requests/{request_id}` | Нет | `auditor`, `key-admin` | Нет |
| `ApproveKey` | `POST /v1/key-requests/{request_id}/approve` | `keys approve-add` | `key-admin` | Да, SoD |
| `RevokeKey` | `POST /v1/keys/{key_id}/revoke` | `keys revoke` | `key-admin` | Да |
| `WatchEvents` | Нет, только gRPC | `watch` | Каждая роль | Нет |

Сервис содержит 22 метода. HTTP/REST обслуживает 21 из них. В первой версии у `ListBreakerRequests`, `GetBreakerOverride`, `RejectBreakerOverride` и `GetKeyRequest` нет команды `grctl`.

### Принятые запросы

Три операции возвращают `202` в HTTP/REST. Ответ содержит заголовок `Location` с относительным адресом текущего состояния:

| Операция | `Location` | Операция, которая читает состояние |
|---|---|---|
| `StartRun` | `/v1/runs/{run_id}` | `GetRun` |
| `RequestBreakerOverride` | `/v1/breaker/overrides/{request_id}` | `GetBreakerOverride` |
| `RequestKey` | `/v1/key-requests/{request_id}` | `GetKeyRequest` |

- В gRPC нет `Location`. Клиент использует `run_id` или `request_id` из сообщения ответа.
- Сервер должен хранить запрос на override не менее 24 часов после его конечного состояния. Каждую запись ключа он должен хранить постоянно.
- После одобрения `GetKeyRequest` возвращает назначенный `key_id`. Сервер никогда не должен назначать `key_id` со значением `requests`.

### Правила операций

- `StartRun` возвращает `202` после того, как сервер сохранил запуск. Результат цикла возвращает `GetRun`.
- `Run.failure_reason` содержит причину в состояниях `blocked` и `failed`. После блокировки circuit breaker она равна `BREAKER_BLOCKED`.
- `RequestBreakerOverride` принимает только хеш последнего заблокированного кандидата. Другой хеш даёт `CANDIDATE_MISMATCH`.
- Override не должен обходить `corrupt_baseline`, `family_mismatch` или пустую цель. Такой запрос даёт `OVERRIDE_FORBIDDEN`.
- Запрос на override истекает через 15 минут после создания, в том числе после одобрения. Чтобы использовать одобрение, начните запуск до `expires_at`.
- `internal/app` расходует одобрение до фиксации цели. Одобрение действует один раз.
- Для `ed25519` метод `RequestKey` требует `public_key` не больше 4096 байт UTF-8. Сервер должен отклонять более длинное значение и каждый управляющий символ, включая U+0080 — U+009F.
- Ключевое слово OpenAPI `maxLength` считает кодовые точки Unicode. Поэтому сервер должен отдельно проверять длину в байтах.
- Для `hkdf-hmac-sha256` запрос `RequestKey` не должен содержать `public_key`. Роли `approver` и `key-admin` недопустимы. Секрет размещают на узле до одобрения.
- У principal одна роль и может быть несколько активных ключей. Запрос с другой ролью для этого principal даёт `ALREADY_EXISTS`.
- Principal `local-host-admin` зарезервирован. Сервер должен отклонять его в поле `subject` и в каждом файле ключей на узле.
- Запрос на ключ истекает через 15 минут. `GetKeyRequest` и `ListKeys` показывают его в состоянии `pending`, чтобы второй principal проверил его до одобрения.
- `RevokeKey` действует немедленно. Сервер также должен закрыть каждый открытый поток этого ключа.

### Постраничный вывод

| Операция | `limit` | По умолчанию | Порядок |
|---|---:|---:|---|
| `ListPrefixes` | От 1 до 1000 | 100 | Порядок снимка |
| `ListAuditRecords` | От 1 до 1000 | 100 | Сначала новые по `recorded_at` |
| `ListBreakerRequests` | От 1 до 500 | 100 | Сначала новые по `requested_at` |
| `ListKeys` | От 1 до 500 | 100 | Сначала новые по `created_at` |

- `cursor` — непрозрачное значение из `next_cursor`. Пустой `next_cursor` отмечает последнюю страницу. `grctl` отправляет `--page-token` как `cursor`.
- `next_cursor` присутствует всегда, использует `snake_case` и никогда не равен `null`. Это намеренное отличие от формы `nextCursor: null`. Оно сохраняет равенство схем JSON и proto3 без обёртки с `null`.
- Элементы с одинаковым временем должны иметь постоянный порядок. Сервер не должен пропускать или повторять элемент между страницами.
- Клиент должен читать страницы, пока `next_cursor` не станет пустым. Сервер никогда не должен молча обрезать список.
- Остальные фильтры не должны меняться между страницами. Иначе сервер возвращает `CURSOR_INVALID`.
- Каждая страница `ListPrefixes` имеет одинаковый `run_id`. Если у сервера больше нет этого снимка, он возвращает `CURSOR_INVALID`.
- У `ListBreakerBaselines` и `ListTargets` нет страниц, потому что их элементы определяет конфигурация демона. Каждый список содержит не больше 1000 элементов. Если конфигурация определяет больше, демон не должен запускаться.

### Поток событий

- `WatchEvents` аутентифицирует один запрос при открытии потока. К этому запросу применяются правила nonce и времени.
- События имеют типы `cycle`, `breaker`, `target` и `key`. Поток начинается с новых событий и не повторяет старые.
- Если клиент читает слишком медленно, сервер закрывает поток с `ResourceExhausted`. Он не должен молча терять событие.
- Событие ключа содержит только идентификатор ключа и состояние, потому что его может прочитать `viewer`.

### Записи аудита

Журнал аудита содержит события удалённого API и локальные события узла. Локальное событие узла создаёт команда на узле, а не запрос.

| Поле | Событие удалённого API | Локальное событие узла |
|---|---|---|
| `wire_protocol` | `http-json` или `grpc-protobuf` | `local` |
| `actor` | Principal, который подписал запрос | `local-host-admin` |
| `key_id` | Всегда непустой | Всегда присутствует, пустая строка `""` |
| `operation` | Полное имя метода Protobuf | `bootstrap.import_keys` или `bootstrap.recover_keys` |
| `action` | Имя мутации, отсутствует для другой запрещённой операции | Равно `operation` |
| `outcome` | `started`, `succeeded`, `failed` или `denied` | `allowed` или `denied` |

```json
{"record_id":"3f1c6a52-8d0e-4c1b-9a77-5b2e4d6f8091","recorded_at":"2026-12-28T12:00:00Z","actor":"local-host-admin","key_id":"","action":"bootstrap.recover_keys","operation":"bootstrap.recover_keys","outcome":"allowed","request_id":"c2d4e6f8-1a3b-4c5d-8e7f-9a0b1c2d3e4f","wire_protocol":"local"}
```

- Поле `actor` содержит principal события. Фильтр `actor=local-host-admin` выбирает все локальные события узла.
- Результат `allowed` означает, что изменение реестра и запись аудита находятся в одной транзакции.
- Если процесс не может открыть хранилище состояния, он не может создать запись. Он должен напечатать ошибку и завершиться с ненулевым кодом.

## Аутентификация

[Справочник CLI grctl](grctl-cli.md#подписанный-запрос) определяет канонический запрос, [хеш тела](grctl-cli.md#хеш-тела), данные `SSHSIG` и параметры HKDF. Этот раздел перечисляет передаваемые значения.

| Заголовок HTTP | Ключ метаданных gRPC | Значение | Наличие |
|---|---|---|---|
| `X-Georoute-Key-Id` | `x-georoute-key-id` | `^[a-z0-9][a-z0-9_-]{0,63}$` | Обязателен |
| `X-Georoute-Auth-Scheme` | `x-georoute-auth-scheme` | `ed25519` или `hkdf-hmac-sha256` | Обязателен |
| `X-Georoute-Timestamp` | `x-georoute-timestamp` | Время RFC 3339 в UTC с точностью до секунды и суффиксом `Z` | Обязателен |
| `X-Georoute-Nonce` | `x-georoute-nonce` | 32 строчных шестнадцатеричных символа | Обязателен |
| `X-Georoute-Salt` | `x-georoute-salt` | 32 строчных шестнадцатеричных символа | Обязателен для `hkdf-hmac-sha256`, запрещён для `ed25519` |
| `X-Georoute-Signature` | `x-georoute-signature` | 128 шестнадцатеричных символов для `ed25519`, 64 для `hkdf-hmac-sha256` | Обязателен |
| `Idempotency-Key` | `idempotency-key` | UUID как 36 строчных символов | Обязателен для мутации, запрещён для других операций |

- Сервер должен посчитать значения каждого имени до чтения одного из них. Он должен отклонить повтор и не должен объединять значения.
- Подписанное поле `operation` содержит цель запроса точно в полученном виде, до любой нормализации.
- Сервер gRPC должен хешировать полученные байты сообщения. Он не должен сериализовать сообщение повторно.
- Сервер должен брать `audience`, principal и допустимую схему из собственных данных.
- Сервер должен сравнивать HMAC за постоянное время.

### Защита от повтора

- Окно времени — 60 секунд в каждую сторону.
- Сервер должен проверить и зарегистрировать `(key_id, nonce)` одной атомарной операцией, после проверки подписи и до обработчика.
- Уже зарегистрированная пара даёт причину `NONCE_REUSED` с `401` или `Unauthenticated`.
- Сервер должен хранить каждую пару не менее 120 секунд, в том числе после перезапуска.

### Идемпотентность

Область записи — `(principal_id, audience, operation, idempotency_key)`. В этой области `operation` — полное имя метода Protobuf. Запись связывает `body_sha256`, подписанное поле `operation` и `wire_protocol`.

| Состояние записи | Результат | Статус HTTP | Статус gRPC |
|---|---|---:|---|
| Новая | Сервер выполняет мутацию | Статус результата | Статус результата |
| Завершена, тот же запрос | Сохранённый ответ | Сохранённый статус | Сохранённый статус |
| Выполняется, тот же запрос | `IDEMPOTENCY_IN_PROGRESS` | `409` | `Aborted` |
| Завершена или выполняется, другой запрос | `IDEMPOTENCY_KEY_REUSED` | `409` | `FailedPrecondition` |
| Результат недоказуем после перезапуска | `OUTCOME_UNKNOWN` | `500` | `Internal` |

- Запрос с другим `wire_protocol` — другой запрос. У gRPC поверх TLS и gRPC через UDS одинаковое значение.
- Сервер должен хранить завершённую запись не менее 24 часов. Он не должен удалять запись выполняемой мутации.
- Для `StartRun` мутация завершена, когда сервер сохранил запуск. Повтор возвращает тот же `run_id`.
- Если перезапуск прервал запуск и результат недоказуем, запуск получает состояние `failed` и причину `OUTCOME_UNKNOWN`.

## RBAC и SoD

| Разрешение | `viewer` | `operator` | `approver` | `auditor` | `key-admin` |
|---|---|---|---|---|---|
| Работоспособность, состояние, префиксы, baseline, цели, события, идентификация | Да | Да | Да | Да | Да |
| Начинать и читать запуски | Нет | Да | Нет | Нет | Нет |
| Читать запросы на override | Нет | Да | Да | Нет | Нет |
| Запрашивать override | Нет | Да | Нет | Нет | Нет |
| Одобрять или отклонять override | Нет | Нет | Да | Нет | Нет |
| Читать журнал аудита | Нет | Нет | Нет | Да | Нет |
| Читать ключи | Нет | Нет | Нет | Да | Да |
| Запрашивать, одобрять или отзывать ключ | Нет | Нет | Нет | Нет | Да |

- Операция без правила в этой таблице запрещена.
- Для `ApproveBreakerOverride` и `ApproveKey` автор запроса не должен его одобрять. Результат — `SOD_SAME_PRINCIPAL`.
- Сервер сравнивает principal. Два ключа одного principal не выполняют SoD.
- Для `RevokeKey` и `RejectBreakerOverride` достаточно одного principal, потому что они только снимают разрешение.
- Principal автоматизации не должен иметь роль `approver` или `key-admin`.
- gRPC, HTTP/REST и UDS должны вызывать одну функцию авторизации.

## Пределы

| Предел | Значение | Результат при превышении |
|---|---:|---|
| Тело запроса или сообщение gRPC после распаковки | 64 KiB | `PAYLOAD_TOO_LARGE` |
| Блок заголовков или метаданные | 16 KiB | Сервер закрывает соединение или поток |
| Сообщение ответа | 32 MiB | Сервер должен вернуть страницу меньшего размера |
| Время чтения одного запроса | 10 s | Сервер закрывает соединение |
| Время обработки одного унарного запроса | 30 s | `DEADLINE_EXCEEDED` |
| Открытые соединения | 128 | Сервер закрывает новое соединение |
| Запросы одного principal | 20 в секунду | `RESOURCE_EXHAUSTED` |
| Открытые потоки событий одного principal | 4 | `RESOURCE_EXHAUSTED` |
| Зарегистрированные nonce | 65536 | `UNAVAILABLE` |
| Записи идемпотентности | 65536 | `UNAVAILABLE` |
| Активные ключи и ожидающие запросы на ключи | 1000 | `RESOURCE_EXHAUSTED` |
| Открытый ключ | 4096 байт UTF-8 | `INVALID_ARGUMENT` |
| Настроенные цели | 1000 | Демон не запускается |
| Настроенные ключи circuit breaker | 1000 | Демон не запускается |

Отозванные ключи и истёкшие запросы на ключи не входят в предел ключей, поэтому они не могут остановить замену.

Замене с перекрытием нужно не меньше одного свободного места в пределе 1000 активных ключей и ожидающих запросов на ключи. Прежний ключ занимает своё место до отзыва. Если `active + pending == 1000`, `RequestKey` завершается отказом с `RESOURCE_EXHAUSTED` (HTTP `429`, gRPC `ResourceExhausted`). Операторы должны поддерживать `active + pending < 1000` или отозвать неиспользуемый ключ до начала замены.

Один principal может занять не больше четверти nonce и четверти записей идемпотентности. Сверх этой квоты сервер возвращает `RESOURCE_EXHAUSTED`. Реализация может уменьшить предел. Увеличение требует изменить этот документ.

## Хранилище состояния и первые ключи

- У каждого демона одно хранилище с одним писателем. Все транспорты используют его совместно.
- Каталог хранилища имеет права `0700`. Его файлы имеют права `0600`. Исключительный `flock` не допускает второго писателя.
- Сервер должен синхронизировать nonce, запись идемпотентности и запись аудита с диском до зависимого действия.
- Если хранилище заполнено, повреждено или недоступно, сервер должен отклонить запрос с `UNAVAILABLE`.
- Первые два ключа `key-admin` поступают из файла начальной настройки на узле. Правила файла определяет [ADR](../adr/0007-control-plane-api-contract.md#8-выдавайте-первые-ключи-на-узле).
- Ключи HMAC автоматизации выдаются на узле. API никогда их не принимает и не возвращает.
- Для начального импорта и восстановления используйте один формат JSON. Корневой объект содержит одно поле `keys` с массивом объектов. В каждой записи обязательны `key_id`, `principal`, `role` (`key-admin`), `auth_scheme` (`ed25519`) и `public_key` (один открытый ключ OpenSSH). Для каждой записи используйте уникальные идентификатор и открытый ключ. Парсер отклоняет повторяющиеся и неизвестные поля.
- Укажите в `StoreOptions.SecretsDir` каталог входных ключей автоматизации на узле. Запишите в `<request_id>.key` 64 шестнадцатеричные цифры. В конце допустим один LF. При одобрении хранилище копирует ключ в `<storeDir>/secrets/<key_id>.key`. При отзыве хранилище удаляет эту копию. Входным файлом управляет администратор узла.

Граница доверия реестра проходит на узле. Ограничьте доступ к каталогу состояния пользователем демона с правами `0700`. Хранилище удерживает исключительную блокировку `.control-plane.lock`. Оно сохраняет реестр и ожидающее записи локальное событие аудита вместе в `state.json`. При перезапуске хранилище завершает запись события в `audit.ndjson` и помечает прерванные изменения как `outcome_unknown`. Размер снимка ограничен 128 МиБ. При ошибке сохранения запросы блокируются до повторного открытия хранилища.

Адаптер каждого транспорта определяет метод и подписываемый путь по одному маршруту. Он передаёт исходное тело в `VerifyAndAuthorizeRole`. При одобрении получите инициатора из сохранённой заявки. Для изменений реестра используйте только возвращённый principal. Вызовите `BeginIdempotency` до проверки изменяемого состояния ресурса и `CompleteIdempotency` до отправки ответа.

### Восстановление потерянных ключей администраторов

Используйте эту процедуру, если потеряны все закрытые ключи роли `key-admin`. Реестр всё ещё содержит активные открытые ключи, поэтому обычный импорт не начинается. Процедуре нужен локальный shell администратора узла.

> **Внимание:** Команда отзывает все прежние ключи `key-admin`. Control plane API и периодические запуски этого демона не работают до шага 5.

1. Остановите демон, например экземпляр `georoute@uz`. В режиме демона его таймер уже отключён:

   ```bash
   sudo systemctl stop georoute@uz.service
   ```

2. Подготовьте файл замены не меньше чем с двумя новыми открытыми ключами Ed25519 роли `key-admin`. Ключи должны принадлежать не менее чем двум разным principal.

3. Установите файл с правами `0600`. Владельцем должен быть пользователь, который выполняет команду:

   ```bash
   sudo install -m 0600 key-admin-recovery /etc/georoute/key-admin-recovery
   ```

4. Выполните команду восстановления от имени пользователя демона, с файлом окружения экземпляра:

   ```bash
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/uz.env -- \
     /usr/local/bin/georoute --control-plane-recover-keys=/etc/georoute/key-admin-recovery
   ```

   Ожидаемый результат: код выхода `0`. Команда не запускает сервер и не начинает запуск.

5. Запустите демон:

   ```bash
   sudo systemctl start georoute@uz.service
   ```

6. Проверьте, что новый ключ работает:

   ```bash
   grctl --context=lab-key-admin auth whoami
   ```

   Ожидаемый результат: роль `key-admin` и новый `key_id`.

7. Проверьте запись аудита от имени principal с ролью `auditor`:

   ```bash
   grctl --context=lab-auditor audit --action=bootstrap.recover_keys
   ```

   Ожидаемый результат: одна запись с результатом `allowed` и значением `wire_protocol` `local`.

Команда выполняет эти правила:

- Она должна взять исключительный `flock` хранилища состояния без ожидания. Если блокировку удерживает другой процесс, она должна завершиться ошибкой без изменений.
- Она должна открывать файл с `O_NOFOLLOW`. Файл должен быть обычным, иметь права `0600`, принадлежать EUID процесса и занимать не больше 64 KiB.
- Она должна отклонять открытый ключ, который есть в реестре в любом состоянии, и principal, у которого есть активный ключ с другой ролью.
- Она должна в одной транзакции отозвать все прежние ключи `key-admin`, импортировать новые ключи и добавить запись аудита.
- Если проверка не прошла после получения блокировки, она должна сохранить реестр без изменений, записать результат `denied` и завершиться с ненулевым кодом.

### Замена ключа автоматизации

Во время замены работают оба ключа, поэтому у автоматизации нет простоя. API передаёт только метаданные ключа. Секрет передаётся только через защищённые файлы.

До шага 1 убедитесь, что `active + pending < 1000`. Новому ключу нужно одно свободное место, пока активен прежний ключ. Если `active + pending == 1000`, `RequestKey` завершается отказом с `RESOURCE_EXHAUSTED` (HTTP `429`, gRPC `ResourceExhausted`), а прежний ключ остаётся активным. В этом случае сначала отзовите неиспользуемый ключ.

1. Запросите ключ для того же principal и той же роли. Используйте первого `key-admin`:

   ```bash
   grctl keys request-add --subject=ci-deploy --role=operator --auth-scheme=hkdf-hmac-sha256 --reason='Planned rotation'
   ```

2. На сервере запишите новый главный ключ как `<REQUEST_ID>.key` в каталог секретов автоматизации. Файл выполняет правила прав, владельца и `O_NOFOLLOW` для файла восстановления. Его предел — 65 байт.

3. Одобрите запрос вторым `key-admin` до истечения 15 минут:

   ```bash
   grctl --context=lab-key-admin keys approve-add "$REQUEST_ID" --reason='Planned rotation'
   ```

   Ожидаемый результат: новый `key_id` активен. Прежний `key_id` тоже активен.

4. Разместите тот же секрет как файл `0600` на каждом клиенте автоматизации. Задайте там новый `key_id`.

5. Проверьте каждый клиент с новым ключом:

   ```bash
   grctl --context=ci-deploy auth whoami
   ```

   Ожидаемый результат: новый `key_id`.

6. Отзовите прежний ключ. Достаточно одного `key-admin`:

   ```bash
   grctl keys revoke "$PREVIOUS_KEY_ID" --reason='Rotation complete'
   ```

Если файла секрета нет, он небезопасен или имеет неверный формат, одобрение даёт `KEY_MATERIAL_UNAVAILABLE`. Запрос остаётся в состоянии `pending`, а прежний ключ — активным.

## Представление в JSON

HTTP/REST не использует стандартное представление Protobuf в JSON. Действуют эти правила:

- Имена полей JSON равны именам полей Protobuf в `snake_case`.
- Тело запроса содержит поля сообщения запроса, которых нет в пути или в параметрах запроса.
- Если единственное поле ответа — одиночное поле типа message, тело равно этому сообщению. Иначе тело равно сообщению ответа. Поле `repeated` всегда сохраняет имя.
- Параметр пути `target_id` — это поле `target` из `GetTargetRequest`.
- Путь `GetBreakerBaseline` содержит пять полей `BreakerKey`.
- Сервер опускает поле без значения. Два поля — исключения и присутствуют всегда: `next_cursor` и `AuditRecord.key_id`. Без значения каждое из них — пустая строка.
- Сервер должен отклонять повторные и неизвестные поля, неверный UTF-8 и данные после объекта JSON.
- Время — строки RFC 3339 в UTC с точностью до секунды. Числа адресов — десятичные строки.

| Enum | Значение JSON | Пример |
|---|---|---|
| `ErrorReason` | Имя без префикса | `ERROR_REASON_NOT_FOUND` — `NOT_FOUND` |
| `BreakerReason` | Имя без префикса строчными буквами | `BREAKER_REASON_COLD_START` — `cold_start` |
| Любой другой enum | Имя без префикса строчными буквами, с `-` вместо `_` | `TARGET_KIND_GOBGP_FEED` — `gobgp-feed` |

Значение с суффиксом `_UNSPECIFIED` никогда не появляется в JSON. В запросе gRPC оно означает «без фильтра» для фильтра и недопустимо для обязательного поля. В `RequestKeyRequest.auth_scheme` оно выбирает `ed25519`.

## Ошибки

HTTP/REST возвращает документ RFC 9457 с типом `application/problem+json`. gRPC возвращает статус и одно сообщение деталей `georoute.v1.ErrorDetail`. Обе формы содержат одинаковые `reason` и `request_id`.

```json
{"type":"urn:georoute:problem:sod-same-principal","title":"Forbidden","status":403,"detail":"approval by the requester is not permitted","instance":"urn:uuid:0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968","reason":"SOD_SAME_PRINCIPAL","request_id":"0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968"}
```

- `type` — это `urn:georoute:problem:` и причина строчными буквами с дефисами.
- `request_id` определяет неудачный запрос HTTP или gRPC. Параметр пути `{request_id}` определяет запрос на override или запрос на ключ.
- `detail` не должен содержать секрет, подпись, отклонённое значение или внутренний текст ошибки.

### Ошибки полей

Если сервер может назвать неверные поля, ответ с `400` или `InvalidArgument` содержит список `errors`. В списке от 1 до 32 элементов типа `FieldViolation`. Он одинаков в `ProblemDetails` и в `ErrorDetail`. Другие ответы его не содержат.

| Поле | Содержимое | Предел |
|---|---|---:|
| `field` | Путь в `snake_case`, например `key.country`, или имя заголовка или параметра запроса. `body` обозначает всё сообщение | 128 символов |
| `code` | Стабильный машиночитаемый код | 64 символа |
| `message` | Объяснение для человека | 256 символов |

| Код | Значение |
|---|---|
| `REQUIRED` | Поля нет |
| `FORBIDDEN` | Поле недопустимо в этом запросе |
| `INVALID_FORMAT` | Значение не имеет нужной формы |
| `INVALID_VALUE` | Значения нет в допустимом наборе |
| `OUT_OF_RANGE` | Число или время вне пределов |
| `TOO_LONG` | Значение длиннее предела |
| `DUPLICATE` | Поле встречается больше одного раза |
| `UNKNOWN` | Объект содержит неизвестное поле. `field` называет объект, а не это поле |

```json
{"type":"urn:georoute:problem:invalid-argument","title":"Bad Request","status":400,"detail":"the request has invalid fields","instance":"urn:uuid:0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968","reason":"INVALID_ARGUMENT","request_id":"0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968","errors":[{"field":"key.country","code":"INVALID_FORMAT","message":"must be two uppercase ASCII letters"},{"field":"reason","code":"REQUIRED","message":"must not be empty"}]}
```

- `message` не должен содержать отклонённое значение или имя неизвестного поля.
- Если в запросе больше 32 неверных полей, сервер возвращает первые 32.
- Клиент должен принимать неизвестный `code`. Новый код — минорное изменение.

### Причины ошибок

Коды выхода — это коды [`grctl`](grctl-cli.md#коды-выхода).

| Причина | Статус HTTP | Статус gRPC | Код выхода |
|---|---:|---|---:|
| `INVALID_ARGUMENT`, `IDEMPOTENCY_KEY_INVALID`, `CURSOR_INVALID` | `400` | `InvalidArgument` | `2` |
| `CONTENT_ENCODING_FORBIDDEN` | `400` | Нет | `2` |
| `AUTHENTICATION_FAILED`, `NONCE_REUSED` | `401` | `Unauthenticated` | `3` |
| `PERMISSION_DENIED`, `SOD_SAME_PRINCIPAL` | `403` | `PermissionDenied` | `3` |
| `NOT_FOUND` | `404` | `NotFound` | `4` |
| `ALREADY_EXISTS` | `409` | `AlreadyExists` | `4` |
| `RUN_IN_PROGRESS`, `IDEMPOTENCY_IN_PROGRESS` | `409` | `Aborted` | `4` |
| `IDEMPOTENCY_KEY_REUSED` | `409` | `FailedPrecondition` | `4` |
| `REQUEST_NOT_PENDING`, `REQUEST_EXPIRED`, `CANDIDATE_MISMATCH`, `OVERRIDE_FORBIDDEN`, `BREAKER_BLOCKED`, `KEY_MATERIAL_UNAVAILABLE` | `412` | `FailedPrecondition` | `4` |
| `PAYLOAD_TOO_LARGE` | `413` | `ResourceExhausted` | `1` |
| `UNSUPPORTED_MEDIA_TYPE` | `415` | Нет | `1` |
| `RESOURCE_EXHAUSTED` | `429` | `ResourceExhausted` | `1` |
| `INTERNAL`, `OUTCOME_UNKNOWN` | `500` | `Internal` | `1` |
| `UNAVAILABLE` | `503` | `Unavailable` | `1` |
| `DEADLINE_EXCEEDED` | `504` | `DeadlineExceeded` | `5` |

В первой версии `BREAKER_BLOCKED` появляется только в `Run.failure_reason`. `grctl run --wait` обрабатывает это поле по той же таблице.

## Совместимость

- Минорное изменение может добавить операцию, необязательное поле или значение enum. Клиент должен принимать неизвестные поля ответа.
- Никогда не меняйте номер, тип или смысл поля Protobuf. Резервируйте номер удалённого поля.
- Несовместимому изменению нужны пакет `georoute.v2` и префикс пути `/v2`.

## Примеры

Эти примеры показывают контракт. Они заработают после завершения реализации.

Прочитайте состояние через HTTP/REST. Nonce и время — тестовые значения:

```text
GET /v1/status?country=UZ HTTP/1.1
Host: control-plane.example.invalid:8443
X-Georoute-Key-Id: op-alice-2026
X-Georoute-Auth-Scheme: ed25519
X-Georoute-Timestamp: 2026-12-28T12:00:00Z
X-Georoute-Nonce: 000102030405060708090a0b0c0d0e0f
X-Georoute-Signature: <SIGNATURE>
```

Тело `POST /v1/runs`:

```json
{"country":"UZ","target":"frr","dry_run":true,"reason":"Check the new source"}
```

Та же операция через `grctl`:

```bash
grctl run --country=UZ --target=frr --dry-run --reason='Check the new source'
```

## Проверка

Выполните каждую команду из корня репозитория в контейнере с нужным инструментом.

1. Проверьте файлы Protobuf. Команде не нужна сеть:

   ```bash
   buf lint api/proto
   ```

2. Проверьте совместимость обмена с веткой `main`. Начните с первого изменения после появления файлов в `main`:

   ```bash
   buf breaking api/proto --against '.git#branch=main,subdir=api/proto'
   ```

3. Проверьте документ OpenAPI валидатором с поддержкой OpenAPI 3.2:

   ```bash
   openapi-spec-validator api/openapi/georoute.yaml
   ```

4. Проверьте политику репозитория в [контейнере разработки](../../../Containerfile.dev):

   ```bash
   go run ./cmd/repoquality
   ```

Ожидаемый результат: каждая команда завершается с кодом `0`.

Реализация также должна пройти [тесты аутентификации](grctl-cli.md#тесты-аутентификации) в gRPC, HTTP/REST и UDS.

## Связанные документы

- [ADR-0007: Предоставляйте control plane через один контракт Protobuf, два транспорта и один путь политики](../adr/0007-control-plane-api-contract.md)
- [ADR-0006: Собирайте операторский CLI grctl отдельным бинарным файлом поверх единого контракта Protobuf](../adr/0006-grctl-operator-cli-architecture.md)
- [Справочник CLI grctl](grctl-cli.md)
- [Контракт circuit breaker](../circuit-breaker.md)
- [Модель угроз безопасности](../security/threat-model.md)
- [Глоссарий](../glossary.md)
