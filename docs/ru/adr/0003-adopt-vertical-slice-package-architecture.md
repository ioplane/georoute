---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "accepted"
date: "2026-12-26"
---

# ADR-0003: Декомпозиция монолитного пакета на четырёхуровневые вертикальные срезы

- **Статус:** Принято
- **Дата:** 2026-12-26

## Контекст

До принятия этого решения 35 исходных и тестовых файлов Go находились в корне репозитория в едином пакете `package main` наряду с `ci/metadata.go` и вспомогательными пакетами в `internal/`. Совмещение разбора флагов CLI, HTTP-клиента RIPE Stat, потокового чтения `bgp.tools`, транзакционного отката FRRouting `vtysh`, вызовов `nftables`, генерации JSON-фида GoBGP, SSH-сессий Cisco IOS XE и HTTP-сервера метрик Prometheus в одном пространстве имён допускало прямую связность через неэкспортируемые идентификаторы и мешало изолированному тестированию срезов.

## Решение

1. Разделить модуль на три тонкие точки входа в `cmd/` (`cmd/georoute`, `cmd/repoquality`, `cmd/cimetadata`) и изолированные пакеты в `internal/` без размещения файлов `.go` в корне репозитория.
2. Выстроить в `internal/` четырёхуровневый ациклический граф зависимостей, направленный внутрь к чистому доменному ядру:
   - **Уровень 0 — Чистое доменное ядро и файловые примитивы:** `internal/cover`, `internal/manifest`, `internal/provenance` (алгебра покрытий CIDR, канонический JSON/HMAC по RFC 8785 и 128-битный sweep-line без импортов ОС, процессов и HTTP) и `internal/fsio` (ограниченное чтение с `O_NOFOLLOW`, `AtomicWrite` и блокировки `flock` без внутренних зависимостей). `internal/sourcehttp` задаёт политику TLS, повторов и условных запросов к источникам без внутренних импортов.
   - **Уровень 1 — Независимые вертикальные срезы:** наблюдаемость (`internal/telemetry`), адаптеры источников (`internal/extras`, `internal/ripe`, `internal/ipintel`, `internal/providers`, `internal/bgptools`) и адаптеры целей маршрутизации (`internal/frr`, `internal/gobgp`, `internal/iosxe`). Срезы источников не импортируют срезы целей и `telemetry`; срезы целей не импортируют сетевые источники и друг друга.
   - **Уровень 2 — Композиция и проверка политик:** `internal/app` связывает флаги CLI, переменные `GEOROUTE_*`, конвейеры источников и диспетчеризацию целей; `internal/repoquality` проверяет политики репозитория и архитектуры без внутренних зависимостей.
   - **Уровень 3 — Точки входа CLI:** `cmd/georoute` сохраняет штамповку версии `-ldflags "-X main.version=..."`, обработку сигналов и коды возврата, делегируя запуск в `internal/app.RunCLI`.
3. Запретить обезличенные и горизонтальные имена пакетов (`util`, `utils`, `common`, `misc`, `types`, `helpers`, `shared`, `controllers`, `services`, `repositories`, `models`, `handlers`).
4. Автоматически проверять манифест импортов, чистоту доменного ядра, отсутствие `.go` в корне и отсутствие циклов в `cmd/repoquality` через AST-анализатор `go/parser`.

## Последствия

- Каждый адаптер источника и каждая цель маршрутизации (`frr`, `gobgp`, `iosxe`) собираются и проходят тесты `-race` + `goleak` изолированно.
- Добавление нового пакета в `internal/` или новой связи между пакетами требует явного обновления манифеста архитектуры в [../../../internal/repoquality/architecture.go](../../../internal/repoquality/architecture.go).
- Публичные флаги CLI, переменные `GEOROUTE_*`, имена метрик Prometheus, JSON-схема GoBGP, маркеры FRR, вывод IOS XE и флаг линковщика `-X main.version` остаются неизменными; команды сборки указывают `./cmd/georoute` и `./cmd/cimetadata`.

## Рассмотренные альтернативы

| Альтернатива | Причина отказа |
|---|---|
| Оставить весь рабочий код в корневом `package main` | Допускает скрытую связность между несвязанными подсистемами и исключает проверку границ на уровне компилятора |
| Горизонтальные слои (`internal/controllers`, `internal/services`, `internal/models`) | Размазывают одну цель маршрутизации по нескольким каталогам и связывают функции горизонтально |
| Публичные пакеты в `pkg/` | Расширяет внешний API Go-модуля при отсутствии внешних библиотечных потребителей |

## Доказательства

- Проверяется автоматически в [../../../internal/repoquality/architecture.go](../../../internal/repoquality/architecture.go) (`no-root-go-file`, `no-generic-package-name`, `architecture-import-boundary`, `architecture-domain-purity`, `architecture-import-cycle`).
- Точка входа и композиция: [../../../cmd/georoute/main.go](../../../cmd/georoute/main.go) и [../../../internal/app/app.go](../../../internal/app/app.go); обзор архитектуры: [../architecture/overview.md](../architecture/overview.md).
