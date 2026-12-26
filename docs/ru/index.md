---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Документация GeoRoute

Этот указатель группирует инженерную и эксплуатационную документацию `georoute` по задачам читателя. Сетевые инженеры и разработчики найдут здесь архитектуру, справочник CLI, инструкции по установке и операционные регламенты.

## Навигация по задачам

| Задача | Документ |
|---|---|
| Изучить разделение control plane и data plane | [architecture/overview.md](architecture/overview.md) |
| Объединить источники RIR, IPinfo, IPLocate, DB-IP, MRT, Geofeed и RPKI | [data-sources.md](data-sources.md) |
| Воспроизвести замеры памяти и процессора многоисточникового цикла в cgroup v2 | [benchmarks.md](benchmarks.md) |
| Проверить флаги CLI, переменные `GEOROUTE_*` и метрики | [configuration.md](configuration.md) |
| Развернуть узел в режиме таймера или демона | [deployment.md](deployment.md) |
| Диагностировать BGP-анонсы и маркировку пакетов | [runbooks/operations.md](runbooks/operations.md) |
| Подключить источник префиксов IP intelligence (TLS 1.3) | [ipintel-client.md](ipintel-client.md) |
| Подписать фид GoBGP (RFC 8785) и проверить дельту CIDR | [manifest-and-diff.md](manifest-and-diff.md) |
| Изучить контракт circuit breaker для деградации покрытия префиксов | [circuit-breaker.md](circuit-breaker.md) |
| Проверить границы доверия и fail-closed защиту | [security/threat-model.md](security/threat-model.md) |
| Сверить правила именования и счётчики идентификаторов | [standards/naming.md](standards/naming.md) |
| Сверить стандарт Go 1.27.5, линтеры и контейнерный CI | [standards/coding-style.md](standards/coding-style.md) |
| Выполнить двуххостовое зеркалирование, выпуск и восстановление релиза | [releasing.md](releasing.md) |
| Уточнить термины и сокращения проекта | [glossary.md](glossary.md) |
| Прочитать принятые архитектурные решения (ADR) | [adr/README.md](adr/README.md) |
| Оформить предложение об изменении архитектуры (RFC) | [rfc/README.md](rfc/README.md) |

Английская версия документации расположена зеркально в [../en/index.md](../en/index.md).
