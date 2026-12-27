---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# Стандарт кодирования и верификации Go

Справочник предназначен для разработчиков, которые изменяют код Go или процессы CI в `georoute`. Он определяет версии инструментов, запрещённые конструкции, правила ошибок, тестов и раннеров. Используйте его, чтобы изменение прошло блокирующую проверку.

Правила форматирования (`gofmt`, `gofumpt`, `goimports`) заданы в [../../../.golangci.yml](../../../.golangci.yml).

## Конвейер проверки

`make podman-ci` выполняет проверки `make ci` в контейнере разработки. GitHub Actions выполняет проверочные задания на раннерах Blacksmith x86_64 и arm64. Релизные задания не используют общий кэш сборки.

```mermaid
flowchart TD
    Change["Изменение кода"] --> Local["make podman-ci"]
    subgraph Container["Контейнер разработки, Go 1.27.5"]
        Format["golangci-lint fmt --diff"] --> Vet["go vet"]
        Vet --> Lint["golangci-lint v2.16.0"]
        Lint --> Policy["cmd/repoquality"]
        Policy --> Vuln["govulncheck v1.11.0"]
        Vuln --> Race["go test -race -shuffle=on"]
        Race --> Coverage["Пороги покрытия"]
    end
    Local --> Format
    Coverage --> X64["CI на Blacksmith x86_64"]
    Coverage --> ARM["CI на Blacksmith arm64"]
    X64 --> Release["Изолированное релизное задание без общего кэша сборки"]
    ARM --> Release
```

## Версии инструментов и зависимостей

| Инструмент | Версия | Правило |
|---|---|---|
| Язык и компилятор Go | `1.27.5` | [../../../go.mod](../../../go.mod) задаёт `go 1.27.5` и `toolchain go1.27.5` |
| Образ контейнера Go | `docker.io/library/golang:1.27.5-trixie` | [../../../Containerfile](../../../Containerfile) и [../../../Containerfile.dev](../../../Containerfile.dev) закрепляют образ по дайджесту sha256 |
| `golangci-lint` | `v2.16.0` | Копируйте официальный файл из образа с закреплённым дайджестом. Никогда не собирайте его через `go install`. Используйте `linters.default: all` и `severity.default: error`. |
| `govulncheck` | `v1.11.0` | Запускайте `golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...` |
| `actionlint` | `v1.7.12` | Проверяйте каждый процесс GitHub Actions |

## Запрещённые конструкции и анализаторы

| Запрещённая конструкция | Причина | Проверка |
|---|---|---|
| `unsafe`, `math/rand`, `io/ioutil`, стандартный `log` | Небезопасная память, слабый генератор случайных чисел, устаревшие API, неструктурированные логи | `depguard` в `.golangci.yml` |
| `fmt.Print*` / `println` | Обходит структурированный `log/slog` или явные потоки `io.Writer` | `forbidigo` в `.golangci.yml` |
| Комментарии `#nosec` | Скрывают замечания безопасности без проверки `nolintlint` | `gosec` (`nosec: false`) + `nolintlint` |
| Изменяемые глобальные переменные пакета | Вызывают скрытые гонки данных между параллельными тестами и циклами демона | `gochecknoglobals` в `.golangci.yml` |
| Неограниченные `io.ReadAll` или `gzip.NewReader` | Допускают OOM или бомбы распаковки из удалённых фидов | Ревью + модульные тесты границ |
| Проглоченные ошибки или замена некорректных входных данных нулём либо пределом | Превращают повреждение данных в скрытый перехват маршрутов | `errcheck`, `gosec` (`G104`), негативные модульные тесты |
| Скрипты `.sh` или шаги CI `run:` из нескольких команд | Ошибки разбиения слов и непроверенная логика shell | `cmd/repoquality` (`no-shell-script`, `workflow-single-command-run`) |

## Политика ошибок, конкурентности и детерминизма

### Ошибки fail-closed

- Оборачивайте внешние ошибки и ошибки ОС через `%w`.
- Определяйте статические sentinel-ошибки (`err113`) для `errors.Is` и `errors.As`.
- Публикуйте файлы только через `CreateTemp` + `Sync` + `Rename`.

Эта функция следует первым двум правилам:

```go
var ErrEmptyFeed = errors.New("empty feed")

func loadFeed(path string) ([]byte, error) {
	raw, err := fsio.ReadRegularBounded(path, maxFeedBytes, false)
	if err != nil {
		return nil, fmt.Errorf("read feed: %w", err)
	}
	if len(raw) == 0 {
		return nil, ErrEmptyFeed
	}

	return raw, nil
}
```

### Жизненный цикл горутин

- Задайте каждой горутине владельца, способ отмены и ожидание завершения до возврата.
- Запускайте `goleak.VerifyTestMain(m)` в `TestMain` каждого пакета Go.

### Детерминизм

- Канонически сортируйте агрегированные покрытия префиксов и результаты сравнения.
- Поддерживайте `SOURCE_DATE_EPOCH` при формировании фидов и SBOM (`cmd/cimetadata`).

### Тесты и покрытие

- Используйте локальные серверы `httptest` и `t.TempDir()`. Тестам запрещён доступ к внешним сетям.
- Задайте [порог покрытия](../../../internal/repoquality/coverage.go) для каждого пакета с рабочими файлами Go.
- Отсутствие результатов и покрытие ниже порога блокируют CI. Сравнение использует число операторов без округления.

## Раннеры GitHub Actions и синтаксис процессов

| Правило | Требование | Проверка |
|---|---|---|
| Метка раннера | Каждое задание выполняется на `blacksmith-4vcpu-ubuntu-2404` или `blacksmith-4vcpu-ubuntu-2404-arm` | `workflow-blacksmith-runner` |
| Блочный YAML | Блочный YAML в UTF-8 только с LF, без flow-коллекций, тегов, якорей, merge-ключей и многострочных plain-скаляров | `workflow-block-yaml` в `cmd/repoquality` + `actionlint` (`v1.7.12`) |
| Динамические значения | Шаги `run:` запрещают подстановку `${{ ... }}`. Передавайте динамические значения через `env:`. | `cmd/repoquality` |

## Политика кэша Blacksmith

### Проверочные задания

Задания CI, CodeQL и предрелизной проверки (`verify`) следуют этим правилам:

- Задайте `cache: false` в `actions/setup-go`, чтобы отключить лишние архивы tar.
- Используйте встроенный `GOCACHEPROG` Blacksmith для Go 1.27.5 для результатов компиляции.
- Задайте `BLACKSMITH_GOCACHEPROG_DISABLE_TEST_SHARING=1` на шагах `-race -shuffle=on`.
- Кэшируйте `~/go/pkg/mod` через расположенный рядом `actions/cache@v6.1.0` во всех трёх проверочных процессах.
- Кэшируйте `~/.cache/go-build/fuzz` только в `CI` (`ci.yml`).

### Изоляция релизов

Задания, которые публикуют артефакты, отключают удалённый кэш сборки:

| Параметр | Значение | Уровень |
|---|---|---|
| `GOCACHEPROG` | `""` | `env` задания и `env` шага, чтобы `$GITHUB_ENV` не включил его снова |
| `GOENV` | `"off"` | `env` задания и `env` шага, чтобы `$GITHUB_ENV` не включил его снова |
| `cache` в `actions/setup-go` | `false` | Шаг |
| `GOCACHE`, `GOMODCACHE` | Изолированные пути `${{ runner.temp }}` | Шаг |

### Sticky Disks для BuildKit

1. Используйте `useblacksmith/setup-docker-builder@v2.4.0` с `cache-key: deploy/docker/Containerfile.release`.
2. Запустите `go run ./cmd/cimetadata clean-buildkitd` до `goreleaser release --clean`.
3. Включите **Branch Protection** для Sticky Disks и Build Cache в `Blacksmith Settings -> Caching`.

С Branch Protection запуски `pull_request` имеют доступ к кэшу только для чтения. Они не могут изменить снимки, которые используют `main` и релизные теги.

## Примеры

Выполните полную проверку из корня репозитория:

```bash
make podman-ci
```

Ожидаемый результат: код выхода `0`.

Выполните тесты на гонки и проверку покрытия в контейнере разработки:

```bash
go test -race -shuffle=on -covermode=atomic -coverprofile=coverage.out ./...
go run ./cmd/repoquality -coverage-profile=coverage.out
```

Выполните отдельную проверку в контейнере разработки:

```bash
golangci-lint run ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

## Связанные документы

- [Стандарт именования](naming.md)
- [Стандарт документации](documentation.md)
- [Модель угроз безопасности](../security/threat-model.md)
- [Процесс релиза](../releasing.md)
