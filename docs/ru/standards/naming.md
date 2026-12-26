---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Стандарт именования

Контракт определяет правила именования файлов, пакетов Go, флагов CLI, объектов маршрутизации, веток и записей архитектурных решений в `github.com/ioplane/georoute`. Каждое правило проверяется автоматически.

## Таблица артефактов

| Тип артефакта | Шаблон | Пример | Проверка |
|---|---|---|---|
| Путь Go-модуля | `github.com/ioplane/georoute` | `github.com/ioplane/georoute/internal/cover` | `go vet ./...` |
| Пакет Go | одно существительное в нижнем регистре | `internal/ipintel`, `internal/frr` | `golangci-lint run ./...` + `no-generic-package-name` |
| Флаг CLI | `kebab-case` в нижнем регистре | `--frr-reload-mode`, `--gobgp-exclude-file` | `RegisterMainFlags` и модульные тесты |
| Переменная окружения | `GEOROUTE_` + `SNAKE_CASE` имени флага | `GEOROUTE_FRR_RELOAD_MODE` | `FlagEnvName` в `internal/app/env.go` |
| FRR route-map (производное) | `MARK-<CC>-EXIT` | `MARK-UZ-EXIT` | `TestApplyDefaults` и `frrName` |
| Маркеры FRR (производные) | `  ! BEGIN-<CC>-FEED-V{4,6}` / `  ! END-<CC>-FEED-V{4,6}` | `  ! BEGIN-RU-FEED-V4` | `TestMarkers` и `cutStrictMarkerBlock` |
| Interval-сеты `nftables` | `<cc>_v4`, `<cc>_v6` в таблице `inet pbr` | `uz_v4`, `uz_v6` | `nftIdentPattern` и проверка `v4 != v6` |
| Объекты Cisco IOS XE | `PL-GEOROUTE-<CC>-V4`, `RM-GEOROUTE-<CC>-OUT` | `PL-GEOROUTE-RU-V4` | `iosxeIdentPattern` при старте |
| Метрики Prometheus | `georoute_<subsystem>_<unit>` | `georoute_frr_reload_duration_seconds` | `TestMetrics_NewRegistersAll` |
| Файлы документации | `docs/{en,ru}/<category>/<kebab-slug>.md` | `docs/ru/security/threat-model.md` | `go run ./cmd/repoquality` |
| Записи ADR | `docs/{en,ru}/adr/NNNN-<kebab-slug>.md` | `docs/ru/adr/0002-separate-bgp-origin-from-nftables-pbr.md` | реестр `docs/ru/adr/README.md` + `cmd/repoquality` |
| Ветка Git | `<type>/<kebab-slug>` | `fix/multi-country-frr-lock` | Ревью pull request |

## Выделение номеров и политика коллизий

- **Номера ADR и RFC:** выделяются монотонно по таблицам в [../adr/README.md](../adr/README.md) и [../rfc/README.md](../rfc/README.md). Выданный номер никогда не переиспользуется после отмены или замены документа.
- **Производные объекты страны:** вычисляются детерминированно из `--country=<CC>`. Нестандартные имена на старых узлах задаются явными флагами `--route-map`, `--nft-set-v4`, `--nft-set-v6` или `--marker-prefix`.
- **Защита от коллизий:** совпадение `--nft-set-v4` с `--nft-set-v6`, а также совпадение канонических путей `--manifest-out`, `--target-output` и `--manifest-key-file` блокирует запуск до выполнения сетевых операций.

## Примеры ошибок и правильных имён

| Ошибочно | Правильно | Причина |
|---|---|---|
| `--nftSetV4` / `GEOROUTE_nftSetV4` | `--nft-set-v4` / `GEOROUTE_NFT_SET_V4` | Нарушает `kebab-case` и автоматическую привязку `GEOROUTE_` |
| `docs/en/only-english.md` без пары в `docs/ru/` | `docs/en/glossary.md` + `docs/ru/glossary.md` | Отклоняется правилом `bilingual-doc-parity` в `cmd/repoquality` |
| `scripts/release.sh` | `cmd/repoquality/main.go` или `cmd/cimetadata/main.go` | Отклоняется правилом `no-shell-script` в `cmd/repoquality` |
| Реальные IP или приватные ASN в тестах | `198.51.100.0/24` и ASN `65536` | Отклоняется правилом `no-private-leak` (требуются RFC 5737 / 3849 / 5398) |
| `uses: actions/checkout@v7` | `uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | Отклоняется правилом `workflow-action-sha-pin` в `cmd/repoquality` |
