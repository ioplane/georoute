---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# Стандарт именования

Справочник предназначен для разработчиков и операторов, которые именуют артефакты в `github.com/ioplane/georoute`. Он определяет шаблон имени и проверку для файлов, пакетов, флагов CLI, объектов маршрутизации, веток и записей решений. Используйте его, чтобы выбрать допустимое имя до создания артефакта.

## Получение идентификаторов

GeoRoute получает имена рабочих объектов из `--country=<CC>`. Имя каждой переменной окружения он получает из имени флага, а не из страны. Диаграмма использует `--country=UZ`.

```mermaid
flowchart LR
    Country["--country=UZ"] --> Upper["Код в верхнем регистре: UZ"]
    Country --> Lower["Код в нижнем регистре: uz"]
    Upper --> RouteMap["FRR route-map: MARK-UZ-EXIT"]
    Upper --> Marker["Маркеры FRR: BEGIN-UZ-FEED-V4, END-UZ-FEED-V4"]
    Upper --> IOSXE["IOS XE: PL-GEOROUTE-UZ-V4, RM-GEOROUTE-UZ-OUT"]
    Lower --> Sets["Наборы nftables: uz_v4, uz_v6"]
    Flag["Имя флага: --frr-reload-mode"] --> Env["Окружение: GEOROUTE_FRR_RELOAD_MODE"]
```

## Таблица имён артефактов

| Тип артефакта | Шаблон | Пример | Проверка |
|---|---|---|---|
| Путь модуля Go | `github.com/ioplane/georoute` | `github.com/ioplane/georoute/internal/cover` | `go vet ./...` |
| Каталог пакета Go | одно существительное в нижнем регистре, без подчёркиваний | `internal/ipintel`, `internal/frr` | `golangci-lint run ./...` + `no-generic-package-name` |
| Флаг CLI | `kebab-case` в нижнем регистре | `--frr-reload-mode`, `--gobgp-exclude-file` | `RegisterMainFlags` + модульные тесты |
| Переменная окружения | `GEOROUTE_` + `SNAKE_CASE` флага CLI в верхнем регистре | `GEOROUTE_FRR_RELOAD_MODE` | `FlagEnvName` в `internal/app/env.go` |
| FRR route-map (производное) | `MARK-<CC>-EXIT` | `MARK-UZ-EXIT` | `TestApplyDefaults` + регулярное выражение `frrName` |
| Пара маркеров FRR (производная) | `  ! BEGIN-<CC>-FEED-V{4,6}` / `  ! END-<CC>-FEED-V{4,6}` | `  ! BEGIN-RU-FEED-V4` | `TestMarkers` + `cutStrictMarkerBlock` |
| Интервальные наборы `nftables` | `<cc>_v4`, `<cc>_v6` в `inet pbr` | `uz_v4`, `uz_v6` | `nftIdentPattern` + проверка `v4 != v6` при запуске |
| Объекты Cisco IOS XE | `PL-GEOROUTE-<CC>-V4`, `RM-GEOROUTE-<CC>-OUT` | `PL-GEOROUTE-RU-V4` | `iosxeIdentPattern` при запуске |
| Ряды метрик Prometheus | `georoute_<subsystem>_<unit>` | `georoute_frr_reload_duration_seconds` | `TestMetrics_NewRegistersAll` |
| Путь документации | `docs/{en,ru}/<category>/<kebab-slug>.md` | `docs/ru/security/threat-model.md` | `go run ./cmd/repoquality` |
| Шаблон документации | `docs/{en,ru}/templates/<doc-type>.md` | `docs/ru/templates/reference.md` | `go run ./cmd/repoquality` (парность) + ревью |
| Файл ADR | `docs/{en,ru}/adr/NNNN-<kebab-slug>.md` | `docs/ru/adr/0002-separate-bgp-origin-from-nftables-pbr.md` | реестр `docs/ru/adr/README.md` + `cmd/repoquality` |
| Ветка Git | `<type>/<kebab-slug>` | `fix/multi-country-frr-lock` | Ревью pull request |

## Выделение номеров и политика коллизий

- **Номера Architecture Decision Record (ADR) и Request for Comments (RFC):** выделяйте их монотонно по таблицам в [../adr/README.md](../adr/README.md) и [../rfc/README.md](../rfc/README.md). Никогда не используйте выданный номер повторно после замены или отзыва документа.
- **Производные объекты страны:** GeoRoute детерминированно получает их из `--country=<CC>`. Для старых нестандартных имён явно задайте `--route-map`, `--nft-set-v4`, `--nft-set-v6` или `--marker-prefix`. Не меняйте значения по умолчанию.
- **Правило коллизий для наборов:** `--nft-set-v4` и `--nft-set-v6` должны различаться.
- **Правило коллизий для путей:** `--manifest-out`, `--target-output` и `--manifest-key-file` должны вести к разным каноническим путям.
- **Поведение при сбое:** коллизия останавливает процесс до любой сетевой операции.

## Ошибочные и правильные имена

| Ошибочно | Правильно | Причина |
|---|---|---|
| `--nftSetV4` / `GEOROUTE_nftSetV4` | `--nft-set-v4` / `GEOROUTE_NFT_SET_V4` | Нарушает `kebab-case` флага и получение имени `GEOROUTE_` |
| `docs/en/only-english.md` (нет пары в `docs/ru/`) | `docs/en/glossary.md` + `docs/ru/glossary.md` | Не проходит `bilingual-doc-parity` в `cmd/repoquality` |
| `scripts/release.sh` | `cmd/repoquality/main.go` или `cmd/cimetadata/main.go` | Не проходит `no-shell-script` в `cmd/repoquality` |
| Реальный публичный IP или внутренний ASN в тестах | `198.51.100.0/24` и ASN `65536` | Не проходит `no-private-leak` (требуются RFC 5737 / RFC 3849 / RFC 5398) |
| `uses: actions/checkout@v7` | `uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | Не проходит `workflow-action-sha-pin` в `cmd/repoquality` |

## Примеры

Покажите имена, которые GeoRoute получает для Узбекистана, без изменения узла:

```bash
sudo georoute --country=UZ --dry-run
```

Сводка содержит производные имена наборов. В примере опущены поля `time` и `run_id`:

```text
level=INFO msg="dry-run summary" country=uz nft_set_v4=uz_v4 v4_count=<N> nft_set_v6=uz_v6 v6_count=<N>
```

Сохраните старые имена на существующем узле:

```bash
sudo georoute \
  --country=UZ \
  --route-map=LEGACY-UZ-EXIT \
  --nft-set-v4=legacy_uz_v4 \
  --nft-set-v6=legacy_uz_v6 \
  --marker-prefix=LEGACY-UZ-FEED \
  --dry-run
```

Проверьте имена репозитория в контейнере разработки:

```bash
go run ./cmd/repoquality
```

Ожидаемый результат: код выхода `0`.

## Связанные документы

- [Стандарт кодирования и верификации Go](coding-style.md)
- [Стандарт документации](documentation.md)
- [Шаблоны документации](../templates/README.md)
- [Справочник конфигурации и CLI](../configuration.md)
