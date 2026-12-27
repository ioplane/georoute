---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Стандарт кодирования и верификации Go

Контракт фиксирует версии компилятора и анализаторов, запрещённые конструкции, обработку ошибок, требования детерминизма и тестирования в `georoute`. Правила форматирования (`gofmt`, `gofumpt`, `goimports`) задаются в [../../../.golangci.yml](../../../.golangci.yml).

## Фиксация инструментария и зависимостей

- **Язык и компилятор:** Go `1.27.5`, закреплённый директивами `go 1.27.5` и `toolchain go1.27.5` в [../../../go.mod](../../../go.mod) и sha256-дайджестом образа `docker.io/library/golang:1.27.5-trixie` в [../../../Containerfile](../../../Containerfile) и [../../../Containerfile.dev](../../../Containerfile.dev).
- **Линтер и форматтер:** официальный бинарный релиз `golangci-lint` `v2.16.0` из закреплённого по дайджесту образа (сборка через `go install` запрещена), профиль `linters.default: all` и `severity.default: error`.
- **Проверка уязвимостей:** `golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...`.

## Запрещённые конструкции и проверяющие инструменты

| Запрещённая конструкция | Причина | Инструмент контроля |
|---|---|---|
| `unsafe`, `math/rand`, `io/ioutil`, пакет `log` | Нарушение безопасности памяти, слабый ГПСЧ, неструктурированные логи | `depguard` в `.golangci.yml` |
| `fmt.Print*` и `println` | Обход структурированного `log/slog` или явного `io.Writer` | `forbidigo` в `.golangci.yml` |
| Комментарии `#nosec` | Подавление проверок безопасности в обход `nolintlint` | `gosec` (`nosec: false`) + `nolintlint` |
| Изменяемые глобальные переменные пакета | Скрытые гонки данных между параллельными тестами и циклами демона | `gochecknoglobals` в `.golangci.yml` |
| Неограниченные `io.ReadAll` и `gzip.NewReader` | Исчерпание памяти при чтении внешних ответов или gzip-бомб | Модульные тесты граничных размеров |
| Проглоченные ошибки или подмена битых данных нулями | Превращение ошибок формата в скрытый перехват маршрутов | `errcheck`, `gosec` (`G104`), негативные тесты |
| Файлы `.sh` и составные команды в `run:` GitHub Actions | Ошибки разбиения слов и непроверяемая shell-логика | `cmd/repoquality` (`no-shell-script`, `workflow-single-command-run`) |

## Политика ошибок, конкурентности и детерминизма

- **Fail-closed ошибки:** оборачивайте ошибки через `%w`, определяйте статические sentinel-значения (`err113`) для `errors.Is`/`errors.As` и публикуйте файлы только через `CreateTemp` + `Sync` + `Rename`.
- **Жизненный цикл горутин:** каждая горутина имеет владельца, сигнал остановки и ожидание завершения. Все пакеты проверяются через `goleak.VerifyTestMain(m)` в `TestMain`.
- **Детерминизм:** покрытия CIDR и отчёты сравнения сортируются канонически; генерация фидов и SBOM (`cmd/cimetadata`) поддерживает `SOURCE_DATE_EPOCH`.
- **Тесты:** выполните `go test -race -shuffle=on -covermode=atomic -coverprofile=coverage.out ./...` с локальными серверами `httptest` и каталогами `t.TempDir()`. Тестам запрещён доступ к внешним сетям.
- **Покрытие:** выполните `go run ./cmd/repoquality -coverage-profile=coverage.out`. Для каждого пакета с рабочим кодом Go задайте [порог покрытия](../../../internal/repoquality/coverage.go). CI отклоняет результат, если данные отсутствуют или покрытие ниже порога. Проверка использует точное число покрытых операторов без округления.

## Раннеры GitHub Actions и политика кэширования Blacksmith

- **Метка раннера и строгий блочный YAML:** все джобы GitHub Actions выполняются на `blacksmith-4vcpu-ubuntu-2404` или `blacksmith-4vcpu-ubuntu-2404-arm` (`workflow-blacksmith-runner`) и проверяются через `actionlint` (`v1.7.12`) и правило `workflow-block-yaml` в `cmd/repoquality` (блочный UTF-8/LF YAML без flow-коллекций, тегов, якорей, merge-ключей и многострочных plain-скаляров; шаги `run:` запрещают прямую подстановку `${{ ... }}` и принимают динамические значения только через `env:`).
- **Кэширование проверок:** проверочные джобы (`CI`, `CodeQL`, `verify`) отключают дублирующее tar-кэширование `actions/setup-go` (`cache: false`), используют нативный `GOCACHEPROG` (Go 1.27.5) с `BLACKSMITH_GOCACHEPROG_DISABLE_TEST_SHARING=1` на шагах `-race -shuffle=on`, кэшируют `~/go/pkg/mod` через колоцированный `actions/cache@v6.1.0` во всех трёх проверочных пайплайнах, а в `CI` (`ci.yml`) дополнительно кэшируют `~/.cache/go-build/fuzz`.
- **Изоляция релизов и Sticky Disk BuildKit:** публикующие релизные джобы отключают внешний кэш компиляции (`GOCACHEPROG=""` и `GOENV="off"` одновременно на уровне job и шагов `env`, исключая переопределение через `$GITHUB_ENV`, `cache: false` в `actions/setup-go` и изолированные каталоги `GOCACHE`/`GOMODCACHE` в `${{ runner.temp }}` на уровне шагов), используют `useblacksmith/setup-docker-builder@v2.4.0` (`cache-key: deploy/docker/Containerfile.release`) и вызывают `go run ./cmd/cimetadata clean-buildkitd` перед `goreleaser release --clean`. В панели `Blacksmith Settings -> Caching` должна быть включена опция **Branch Protection** для Sticky Disks и Build Cache, чтобы `pull_request` джобы имели доступ к кэшу только на чтение и не могли изменить снимки, используемые веткой `main` и релизными тегами.
