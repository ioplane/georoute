# Участие в разработке GeoRoute

GeoRoute управляет BGP-анонсами и таблицами policy routing ядра Linux на пограничных узлах. Каждое изменение должно сохранять fail-closed обработку ошибок, детерминированный вывод и атомарный откат.

## Инженерные требования

1. **Строгий порядок и атомарный откат.** В режиме `--target=frr` кандидат `frr.conf` проходит проверку `vtysh -C` до изменения nftables, сеты `inet pbr` обновляются одной транзакцией `nft -f -` до BGP-анонса, а блокировка `.georoute-frr.lock` удерживается на всём цикле чтения и записи `frr.conf`. Подробности — в [docs/ru/architecture/overview.md](docs/ru/architecture/overview.md).
2. **Fail-closed разбор входных данных.** Ограничивайте размер всех внешних ответов и файлов, отклоняйте символьные ссылки (`O_NOFOLLOW`), маршруты по умолчанию `/0` и адреса IPv4-mapped IPv6.
3. **Ноль замечаний анализаторов.** Код обязан проходить `golangci-lint` v2.16.0 (`default: all`), `govulncheck`, `go test -race` с `goleak` и `go run ./cmd/repoquality`.
4. **Проверка только в контейнере.** Запускайте сборку, форматирование, линтеры и тесты в образе `Containerfile.dev` (`make podman-ci`). Shell-скрипты `.sh` и многострочные `run:` в CI запрещены.
5. **Двуязычная документация.** При изменении флагов, метрик или процедур синхронно обновляйте `docs/en/` и `docs/ru/`.

## Разработка в контейнере

```bash
make podman-build
make podman-test
make podman-ci
```

Команда `make podman-ci` выполняет ту же цепочку проверок, что и GitHub Actions.

## Сообщения коммитов и выпуски

Используйте [Conventional Commits](https://www.conventionalcommits.org/ru/v1.0.0/) для автоматического расчёта версий SemVer и формирования [CHANGELOG.md](CHANGELOG.md) через Release Please:

```text
feat(ipintel): add boundary-point oracle check after blocklist subtraction
fix(frr): serialize multi-country frr.conf updates under shared flock
docs(runbook): add packet mark verification steps
```

Допустимые типы: `feat`, `fix`, `perf`, `sec`, `refactor`, `docs`, `test`, `build`, `ci`, `chore`.

## Кодекс поведения

См. [CODE_OF_CONDUCT.ru.md](CODE_OF_CONDUCT.ru.md).
