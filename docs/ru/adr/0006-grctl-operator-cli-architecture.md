---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "accepted"
date: "2026-12-28"
doc_type: "adr"
template: "../templates/adr.md"
---

# ADR-0006: Собирайте операторский CLI grctl отдельным бинарным файлом поверх единого контракта Protobuf

Запись предназначена для сопровождающих и разработчиков, которые создают операторский интерфейс командной строки (CLI) `grctl`. Она фиксирует границы пакетов, транспорт и зависимости CLI. После чтения вы сможете реализовать `grctl` без изменения бинарного файла демона `georoute`.

- **Статус:** Принято
- **Дата:** 2026-12-28
- Слияние #61 завершает реализацию CLI в `main`.

[Справочник CLI grctl](../specs/grctl-cli.md) определяет все команды, флаги, коды выхода и правила безопасности. Эта запись объясняет причины.

## Жизненный цикл

```mermaid
stateDiagram-v2
    state "Предложено" as Proposed
    state "Принято" as Accepted
    state "Отклонено" as Rejected
    state "Заменено" as Superseded
    state "Устарело" as Deprecated
    [*] --> Proposed
    Proposed --> Accepted
    Proposed --> Rejected
    Accepted --> Superseded
    Accepted --> Deprecated
    Rejected --> [*]
    Superseded --> [*]
    Deprecated --> [*]
```

## Контекст

Ниже описано состояние системы на момент принятия решения, до его реализации. Реализация уже входит в ветку `main`.

- Операторы управляют `georoute` флагами процесса, а состояние читают из журналов, проб и метрик. В репозитории нет интерфейса удалённого управления.
- Задача #48 определяет контракт control plane API. Сервер реализуют задачи #54, #49 и #55. Задача #59 определяет этот контракт. Задачи #60 и #61 реализуют CLI.
- Пакетов `cmd/grctl`, `internal/grctl` и `internal/controlplane/client` ещё нет.
- `georoute` работает на выходных узлах с доступом к FRR и `nftables`. Каждая новая зависимость увеличивает поверхность атаки.
- [ADR-0003](0003-adopt-vertical-slice-package-architecture.md) определяет четыре уровня пакетов. Он относит `internal/cover`, `internal/manifest` и `internal/fsio` к Tier 0, а `internal/extras` — к Tier 1.
- [architecture.go](../../../internal/repoquality/architecture.go) проверяет прямые импорты. Транзитивные зависимости он не проверяет.
- [fsio.go](../../../internal/fsio/fsio.go), [private.go](../../../internal/fsio/private.go) и [extras.go](../../../internal/extras/extras.go) импортируют `golang.org/x/sys/unix` без тегов сборки. Пакеты `internal/fsio` и `internal/extras` не поддерживают Windows.
- [go.mod](../../../go.mod) уже содержит `golang.org/x/crypto v0.62.0` с пакетом `ssh/agent`. `internal/manifest` берёт HKDF из стандартной библиотеки Go.

## Решение

### 1. Используйте один модуль Go и два бинарных файла

1. `cmd/grctl` — новая команда в модуле `github.com/ioplane/georoute`.
2. `cmd/georoute` никогда не импортирует `internal/grctl` или библиотеку CLI.
3. Оба бинарных файла собираются из одного коммита и имеют одну версию.
4. Офлайн-флаги `georoute` остаются на месте. `grctl` их не заменяет.

Компоновщик Go включает только пакеты, которые импортирует бинарный файл. Поэтому новая команда в модуле не добавляет код в `georoute`. Справочник CLI определяет [измерение размера](../specs/grctl-cli.md#измерение-размера-бинарного-файла), которое это доказывает.

### 2. Сохраняйте границы пакетов из ADR-0003

```mermaid
flowchart TD
    subgraph T3["Tier 3: команды"]
        Grctl["cmd/grctl"]
        Daemon["cmd/georoute"]
    end
    subgraph T2["Tier 2: композиция"]
        Cli["internal/grctl"]
        App["internal/app"]
    end
    subgraph T1["Tier 1: срезы"]
        Client["internal/controlplane/client"]
        Extras["internal/extras"]
        Slices["frr, iosxe, gobgp, ocserv, providers, telemetry"]
    end
    subgraph T0["Tier 0: примитивы"]
        Prim["fsio, manifest, cover"]
        Prov["provenance"]
    end
    Grctl --> Cli
    Cli --> Client
    Cli --> Extras
    Cli --> Prim
    Extras --> Prim
    Daemon --> App
    App --> Slices
    App --> Extras
    App --> Prim
    App --> Prov
    Cli -.->|"Запрещено"| App
    Cli -.->|"Запрещено"| Slices
    Cli -.->|"Запрещено"| Prov
```

| Пакет | Уровень | Допустимые внутренние импорты |
|---|---|---|
| `cmd/grctl` | 3 | `internal/grctl` |
| `internal/grctl` | 2 | `internal/controlplane/client`, `internal/fsio`, `internal/manifest`, `internal/cover`, `internal/extras` |
| `internal/controlplane/client` | 1 | `api/gen/georoute/v1`, сгенерированный пакет Protobuf из задачи #54 |

`internal/extras` разбирает файлы CIDR. Это срез источника уровня Tier 1, но он не использует сеть. Эта запись не меняет его уровень.

`grctl` не должен зависеть от этих пакетов ни напрямую, ни транзитивно:

- `internal/app`
- `internal/frr`
- `internal/iosxe`
- `internal/gobgp`
- `internal/ocserv`
- `internal/providers`
- `internal/provenance`
- `internal/telemetry`

Задача, которая первой добавляет код Go пакета, регистрирует его в манифесте импортов. Задача #48 владеет файлами Protobuf и не добавляет код Go. Задача #54 генерирует `api/gen/georoute/v1` и регистрирует его. Пакеты сервера перечисляет [ADR-0007](0007-control-plane-api-contract.md).

Границу должны защищать две проверки:

1. Задача #60 добавляет `cmd/grctl`, `internal/grctl` и `internal/controlplane/client` в манифест импортов [architecture.go](../../../internal/repoquality/architecture.go).
2. Задача #60 добавляет в `cmd/repoquality` проверку на Go, которая читает `go list -deps`. Проверка завершается ошибкой, если `grctl` достигает запрещённого пакета.

Та же проверка завершается ошибкой, если `cmd/georoute` достигает библиотеки CLI. Она написана на Go, потому что репозиторий запрещает конвейеры shell в CI. Она должна выполняться для `linux/amd64` и `linux/arm64` с теми же значениями `CGO_ENABLED=0`, `GOOS` и `GOARCH`, что и сборка.

### 3. Используйте gRPC и HTTP/REST поверх одной схемы Protobuf

1. Файлы Protobuf v3 — единственный источник истины для сообщений, методов и ошибок.
2. Канонический удалённый транспорт — gRPC с `google.golang.org/grpc v1.86.0`.
3. Второй транспорт — HTTP/REST с документом OpenAPI 3.2.1. Он обслуживает унарные операции. CI должен проверять соответствие документа схеме Protobuf.
4. Оба транспорта используют Transport Layer Security (TLS) 1.3 для удалённого доступа.
5. Локальный доступ использует gRPC через Unix domain socket (UDS) с правами `0660` или `0600`. Сервер проверяет учётные данные процесса (peercred) для каждого соединения.
6. Одна функция авторизации обслуживает все транспорты. У транспорта никогда нет собственных правил доступа.

Проект не добавляет ConnectRPC.

| Критерий | gRPC и HTTP/REST | ConnectRPC v2 |
|---|---|---|
| Проверяемые сетевые контракты | gRPC и документированный интерфейс REST | Дополнительный контракт Connect |
| Согласованность с задачей #48 | Один стек на сервере и клиенте | Второй стек сервера и клиента |
| Контракт для клиентов без Protobuf | Документ OpenAPI 3.2.1 | Документ OpenAPI всё равно нужен |
| Проверки безопасности | Один interceptor и один HTTP middleware вызывают одну функцию | Ещё одна точка входа для той же функции |

ConnectRPC не отменяет контракт REST, которого требует задача #48. Он добавил бы библиотеку, генератор кода и тесты соответствия для тех же операций.

### 4. Зафиксируйте набор зависимостей

| Зависимость | Версия | Допустимое применение |
|---|---|---|
| `github.com/spf13/cobra` | `v1.10.2` | Дерево команд, справка и автодополнение shell |
| `github.com/pelletier/go-toml/v2` | `v2.4.3` | `~/.config/grctl/config.toml` |
| `go.yaml.in/yaml/v4` | `v4.0.0` | Только кодировщик для `--output yaml` |
| `golang.org/x/term` | `v0.49.0` | Запрос парольной фразы без эха |
| `google.golang.org/grpc` | `v1.86.0` | Клиент control plane |
| `golang.org/x/crypto` | `v0.62.0`, уже в `go.mod` | `ssh` и `ssh/agent` для подписей оператора |
| `text/tabwriter`, `encoding/json` | Стандартная библиотека Go | Вывод таблиц и JSON |

- Библиотеки CLI импортирует только `internal/grctl`. На стороне клиента gRPC импортирует только `internal/controlplane/client`.
- `grctl` никогда не разбирает входные данные YAML.
- Задача #60 должна сверить каждую версию с прокси модулей Go при изменении `go.mod`. Другая версия требует изменить эту запись до её принятия.

Две зависимости запрещены в ядре:

- **`gopkg.in/yaml.v3`:** репозиторий с исходным кодом архивирован. Новый код не должен зависеть от модуля без сопровождения.
- **`zalando/go-keyring`:** ядро не должно требовать CGO или службу сеанса рабочего стола. Выходные узлы и задания CI могут работать без такой службы. `ssh-agent` уже хранит ключи операторов вне `grctl`.

### 5. Собирайте статические бинарные файлы для восьми платформ

`grctl` использует `CGO_ENABLED=0` на каждой платформе:

| Операционная система | `amd64` | `arm64` |
|---|---|---|
| Linux | Да | Да |
| macOS | Да | Да |
| Windows | Да | Да |
| FreeBSD | Да | Да |

Windows — цель, а не текущая возможность. Эти файлы в графе зависимостей `grctl` содержат код Unix без тегов сборки:

| Файл | Код Unix |
|---|---|
| [internal/fsio/fsio.go](../../../internal/fsio/fsio.go) | `unix.Flock`, `unix.O_NOFOLLOW`, `syscall.Stat_t` |
| [internal/fsio/private.go](../../../internal/fsio/private.go) | `unix.O_NOFOLLOW`, `syscall.Stat_t` |
| [internal/extras/extras.go](../../../internal/extras/extras.go) | `unix.O_NOFOLLOW` |

Задача #60 должна разделить платформенный код тегами сборки во всём графе зависимостей `grctl`. В этот объём входят `internal/fsio` и `internal/extras`. Файлы для Windows должны отклонять символическую ссылку и проверять владельца файла и список управления доступом. Если проверка невозможна, `grctl` должен отклонить файл.

Критерии приёмки задачи #60 должны включать обе сборки для Windows. Выполните их в контейнере разработки:

```bash
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o build/windows-amd64/grctl.exe ./cmd/grctl
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -o build/windows-arm64/grctl.exe ./cmd/grctl
```

Ожидаемый результат: каждая команда завершается с кодом `0`. Решающая проверка — сборки, потому что новый импорт может добавить код Unix вне таблицы.

### 6. Определите решения безопасности в общем контракте

- Клиент принимает только TLS 1.3 и не имеет флага, который отключает проверку сертификата.
- Операторы подписывают запросы ключами Ed25519. Автоматизация подписывает запросы с помощью HKDF-SHA-256 и HMAC-SHA-256.
- Управление доступом на основе ролей (RBAC) и разделение обязанностей (SoD) дают одинаковый результат на каждом транспорте.

[Модель безопасности](../specs/grctl-cli.md#модель-безопасности) определяет детали.

## Последствия

- **Проще:** операторы проверяют много выходных узлов и управляют ими без shell на каждом узле.
- **Проще:** бинарный файл `georoute` не содержит парсера команд, декодера TOML и кодировщика YAML.
- **Проще:** одна схема Protobuf даёт одинаковое поведение в gRPC и HTTP/REST.
- **Сложнее:** `grctl` не может проверить содержимое фида GoBGP Schema v2. Этот код находится в `internal/gobgp`. Для полной проверки операторы используют `georoute`.
- **Сложнее:** поддержка Windows требует переноса кода безопасной работы с файлами в `internal/fsio` и `internal/extras` и отдельного тестового runner.
- **Сложнее:** каждой унарной операции control plane нужны тест gRPC и тест REST с одинаковым результатом авторизации.
- **Сопровождение:** сопровождающие обновляют манифест импортов и проверку транзитивных зависимостей при каждой новой связи пакетов.
- **Сопровождение:** сопровождающие следят за уведомлениями безопасности новых модулей.
- **Сопровождение:** [.goreleaser.yml](../../../.goreleaser.yml) требует новых записей сборки для `grctl`. Сейчас в нём нет сборки для Windows.

Первая диаграмма показывает текущие зоны доверия `georoute`, от Zone 0 до Zone 3.

![Границы доверия georoute](../../assets/threat-model-boundaries.svg)

Вторая диаграмма, из задачи #48, показывает зоны control plane, от Zone C0 до Zone C4. `grctl` находится в Zone C0. Диаграмма входит в `main`.

![Границы доверия control plane API georoute](../../assets/control-plane-trust-boundaries.svg)

## Альтернативы

| Альтернатива | Причина отказа |
|---|---|
| Добавить подкоманды в `georoute` | Бинарный файл демона содержал бы библиотеки CLI на каждом выходном узле |
| Создать вложенный модуль Go в этом репозитории | Go ограничивает импорт `internal` по префиксу пути импорта, поэтому вложенный модуль с тем же префиксом мог бы их импортировать. Второй `go.mod` добавляет отдельное управление версиями, директиву `replace` и согласование релизов. Он не уменьшает бинарный файл `georoute` |
| Создать отдельный репозиторий с другим путём модуля | Go отклонил бы импорт пакетов `internal`, и `grctl` понадобились бы копии кода манифеста и покрытия |
| Импортировать `internal/app` ради полного набора функций | `grctl` содержал бы код FRR, IOS XE и провайдеров |
| Использовать ConnectRPC v2 | Он добавляет второй сетевой стек рядом со стеком из задачи #48 |
| Использовать только HTTP/REST | Команде `watch` нужен типизированный серверный поток, который предоставляет gRPC |
| Использовать только gRPC | У клиентов без инструментов Protobuf не было бы документированного интерфейса |
| Использовать пакет `flag` без библиотеки команд | Проект сопровождал бы собственное дерево команд, справку и автодополнение для трёх shell |
| Хранить секреты через `zalando/go-keyring` | Ядро не должно требовать CGO или службу сеанса рабочего стола |

## Доказательства

- [ADR-0003](0003-adopt-vertical-slice-package-architecture.md) определяет уровни пакетов.
- [architecture.go](../../../internal/repoquality/architecture.go) содержит манифест импортов и проверку прямых импортов.
- [artifacts.go](../../../internal/app/artifacts.go) показывает, что проверки содержимого Schema v2 и ocserv используют `internal/gobgp` и `internal/ocserv`.
- [manifest.go](../../../internal/manifest/manifest.go) реализует домены подписи, HKDF и HMAC.
- [fsio.go](../../../internal/fsio/fsio.go) реализует чтение с ограничением размера и показывает зависимость от Unix.
- [private.go](../../../internal/fsio/private.go) и [extras.go](../../../internal/extras/extras.go) показывают остальные зависимости `grctl` от Unix.
- [go.mod](../../../go.mod) перечисляет текущие зависимости и не содержит библиотек CLI.
- [Справочник CLI grctl](../specs/grctl-cli.md) содержит полный контракт интерфейса.

Эти команды показывают текущие зависимости демона. Выполните их в контейнере разработки:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go list -deps ./cmd/georoute
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go list -deps ./cmd/georoute
```

Ожидаемый результат: вывод не содержит пакетов `cobra`, `go-toml`, `yaml` и `golang.org/x/term`.
