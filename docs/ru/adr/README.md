---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# Записи архитектурных решений (ADR)

Реестр предназначен для сопровождающих и разработчиков, которые меняют устройство `georoute`. Он перечисляет все выданные записи архитектурных решений (ADR) и задаёт их жизненный цикл. Используйте его, чтобы найти решение или выделить следующий номер.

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

| Статус | Значение |
|---|---|
| `proposed` | Запись на рассмотрении и может меняться |
| `accepted` | Решение действует. Текст заморожен |
| `rejected` | Рецензенты отклонили решение |
| `superseded` | Решение заменяет более поздний ADR |
| `deprecated` | Решение больше не действует, замены нет |

Принятые записи неизменяемы. Новое решение получает следующий номер и помечает старую запись полем `superseded-by: ADR-NNNN`. Для `0001`, `0002` и `0003` замену указывает только этот реестр.

## Реестр выданных номеров ADR

| Номер | Название | Статус | Дата |
|---|---|---|---|
| [ADR-0001](0001-record-architecture-decisions.md) | Ведение записей архитектурных решений (ADR) и предложений (RFC) | Принято | 2026-06-15 |
| [ADR-0002](0002-separate-bgp-origin-from-nftables-pbr.md) | Разделение BGP-анонсов и пересылки пакетов через nftables PBR | Принято | 2026-06-15 |
| [ADR-0003](0003-adopt-vertical-slice-package-architecture.md) | Декомпозиция монолитного пакета на четырёхуровневые вертикальные срезы | Принято | 2026-12-26 |
| [ADR-0004](0004-gobgp-feed-schema-v2-multi-policy.md) | Публикуйте группы политик в фиде GoBGP Schema v2 | Принято | 2026-12-28 |
| [ADR-0005](0005-ocserv-split-tunnel-export-contract.md) | Экспортируйте маршруты split-tunnel для ocserv подписанным профилем в режиме render | Принято | 2026-12-28 |
| [ADR-0006](0006-grctl-operator-cli-architecture.md) | Собирайте операторский CLI grctl отдельным бинарным файлом поверх единого контракта Protobuf | Предложено | 2026-12-28 |
| [ADR-0007](0007-control-plane-api-contract.md) | Предоставляйте control plane через один контракт Protobuf, два транспорта и один путь политики | Предложено | 2026-12-28 |

Следующий свободный номер — `0008`.

## Создание записи

1. Скопируйте [шаблон ADR](../templates/adr.md) на обоих языках из корня репозитория. Замените имя из примера:

   ```bash
   cp docs/en/templates/adr.md docs/en/adr/0008-example-decision.md
   cp docs/ru/templates/adr.md docs/ru/adr/0008-example-decision.md
   ```

2. Замените содержание примера и удалите все указания.
3. Укажите `date` и `last_reviewed` в обоих файлах.
4. Добавьте одну строку в этот реестр и в его английскую версию.
5. Выполните проверки из [стандарта документации](../standards/documentation.md).

Если решение ещё нужно рассмотреть, начните с [RFC](../rfc/README.md).
