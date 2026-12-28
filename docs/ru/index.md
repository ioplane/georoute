---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "index"
template: "templates/README.md"
---

# Документация GeoRoute

Указатель предназначен для сетевых операторов и разработчиков, которые используют или меняют `georoute`. Он перечисляет все действующие документы по задачам. Используйте его, чтобы открыть один документ с ответом на свой вопрос.

## Быстрый старт

Проверьте фид страны без изменения системы. Команде нужны только установленный бинарный файл и доступ по HTTPS:

```bash
georoute --country=UZ --dry-run
```

Ожидаемый результат: код выхода `0` и запись `dry-run summary` с числом префиксов. Чтобы установить бинарный файл, начните с [руководства по развёртыванию](deployment.md).

## Карта документации

```mermaid
flowchart LR
    Index["Указатель документации"] --> Arch["Архитектура"]
    Index --> Ops["Эксплуатация и руководства"]
    Index --> Ref["Справочники"]
    Index --> Std["Стандарты и шаблоны"]
    Index --> Dec["Решения"]
    Arch --> ArchDocs["Обзор, потоковая обработка, модель угроз"]
    Ops --> OpsDocs["Развёртывание, Helm, runbook, манифесты, замеры, релизы"]
    Ref --> RefDocs["Конфигурация, наблюдаемость, источники, IP intelligence, circuit breaker, GoBGP Schema v2, split-tunnel для ocserv, CLI grctl, control plane API, глоссарий"]
    Std --> StdDocs["Документация, именование, стиль кода, шаблоны"]
    Dec --> DecDocs["Реестры ADR и RFC"]
```

## Архитектура

| Задача | Документ |
|---|---|
| Изучить разделение control plane и data plane | [architecture/overview.md](architecture/overview.md) |
| Изучить потоковое слияние нескольких источников | [architecture.md](architecture.md) |
| Проверить границы доверия и fail-closed защиту | [security/threat-model.md](security/threat-model.md) |

## Эксплуатация и руководства

| Задача | Документ |
|---|---|
| Развернуть выходной узел в режиме таймера или демона | [deployment.md](deployment.md) |
| Развернуть в Kubernetes как Deployment или CronJob | [helm.md](helm.md) |
| Диагностировать анонсы BGP и маркировку пакетов на дежурстве | [runbooks/operations.md](runbooks/operations.md) |
| Подписать фид GoBGP (RFC 8785) и ограничить долю удаляемых CIDR | [manifest-and-diff.md](manifest-and-diff.md) |
| Воспроизвести замеры памяти и процессора многоисточникового цикла в cgroup v2 | [benchmarks.md](benchmarks.md) |
| Выполнить двуххостовое зеркалирование, проверки релизного PR и восстановление | [releasing.md](releasing.md) |

## Справочники

| Задача | Документ |
|---|---|
| Найти флаги CLI, переменные `GEOROUTE_*` и коды выхода | [configuration.md](configuration.md) |
| Найти пробы HTTP, метрики Prometheus и OpenMetrics 1.0, поля журнала и экспортёры OTLP/gRPC и OTLP/HTTP | [observability.md](observability.md) |
| Объединить источники RIR, IPinfo, IPLocate, DB-IP, MRT, Geofeed и RPKI | [data-sources.md](data-sources.md) |
| Подключить источник префиксов IP intelligence (TLS 1.3) | [ipintel-client.md](ipintel-client.md) |
| Изучить контракт circuit breaker для деградации покрытия префиксов | [circuit-breaker.md](circuit-breaker.md) |
| Найти поля, флаги и правила проверки фида GoBGP Schema v2 | [specs/gobgp-feed-schema-v2.md](specs/gobgp-feed-schema-v2.md) |
| Найти директивы, флаги и бюджеты маршрутов split-tunnel для ocserv | [specs/ocserv-split-tunnel.md](specs/ocserv-split-tunnel.md) |
| Найти команды, конфигурацию и коды выхода `grctl` | [specs/grctl-cli.md](specs/grctl-cli.md) |
| Найти операции, роли и ошибки control plane API | [specs/control-plane-api.md](specs/control-plane-api.md) |
| Уточнить термины и сокращения проекта | [glossary.md](glossary.md) |

## Стандарты и шаблоны

| Задача | Документ |
|---|---|
| Написать пару документов, которая проходит проверку и ревью | [standards/documentation.md](standards/documentation.md) |
| Сверить правила именования и счётчики идентификаторов | [standards/naming.md](standards/naming.md) |
| Сверить стандарт Go 1.27.5, линтеры и контейнерный CI | [standards/coding-style.md](standards/coding-style.md) |
| Выбрать шаблон для нового документа | [templates/README.md](templates/README.md) |

Каталог содержит шаблоны для документов [architecture](templates/architecture.md), [how-to](templates/howto.md), [reference](templates/reference.md), [runbook](templates/runbook.md), [ADR](templates/adr.md) и [RFC](templates/rfc.md).

## Решения

| Задача | Документ |
|---|---|
| Прочитать принятые архитектурные решения (ADR) | [adr/README.md](adr/README.md) |
| Узнать, почему проект записывает решения | [ADR-0001](adr/0001-record-architecture-decisions.md) |
| Узнать, почему анонсы BGP отделены от маршрутизации по политикам | [ADR-0002](adr/0002-separate-bgp-origin-from-nftables-pbr.md) |
| Узнать, почему пакеты образуют четыре уровня | [ADR-0003](adr/0003-adopt-vertical-slice-package-architecture.md) |
| Узнать, почему Schema v2 публикует группы политик (принято) | [ADR-0004](adr/0004-gobgp-feed-schema-v2-multi-policy.md) |
| Узнать, почему GeoRoute создаёт только маршрутные профили ocserv с опциональной подписью (принято) | [ADR-0005](adr/0005-ocserv-split-tunnel-export-contract.md) |
| Узнать, почему операторский CLI `grctl` — отдельный бинарный файл (принято) | [ADR-0006](adr/0006-grctl-operator-cli-architecture.md) |
| Узнать, почему у control plane API два транспорта и один путь политики (принято) | [ADR-0007](adr/0007-control-plane-api-contract.md) |
| Предложить сквозное изменение архитектуры (RFC) | [rfc/README.md](rfc/README.md) |

Английская версия документации расположена зеркально в [../en/index.md](../en/index.md).
