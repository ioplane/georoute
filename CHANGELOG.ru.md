# Журнал изменений

Все значимые изменения проекта GeoRoute документируются в этом файле.
Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
версионирование следует [SemVer](https://semver.org/lang/ru/spec/v2.0.0.html).

## [Unreleased]

### Добавлено
- Перенос модуля Go и публикации OCI-образов в пространство `github.com/ioplane/georoute` (`ghcr.io/ioplane/georoute`).
- Источник IP intelligence поверх TLS 1.3 (`--source=ipintel`, `--ipintel-url`, `--ipintel-token-file`, `--ipintel-ca-file`, `--ipintel-blocklists`) с перечитыванием `0600` токена на каждом цикле, занулением секрета в памяти, защитой от циклов пагинации и проверкой вычитания блок-листов по граничным точкам интервалов.
- Генератор JSON-фидов для инжектора GoBGP (`--target=gobgp-feed --mode=render`) с фильтрацией семейств (`all|ipv4|ipv6`), вычитанием защищённых CIDR, проверкой минимальности покрытия и воспроизводимым временем `SOURCE_DATE_EPOCH`.
- Криптографическая подпись и офлайн-проверка манифестов фидов по RFC 8785 JCS + HKDF-SHA-256 / HMAC-SHA-256 (`--manifest-out`, `--manifest-key-file`, `--verify-manifest`, `--verify-feed`), а также точное сравнение наборов CIDR (`--diff-prev`, `--diff-next`, `--max-drop-ratio`).
- Инкрементальный режим обновления FRR через `vtysh` (`--frr-reload-mode=incremental`, `--vtysh-binary`, `--run-timeout`) с порядком make-before-break, поддержкой VRF и компенсирующим откатом.
- Опциональная сверка префиксов по origin ASN из `bgp.tools` (`--bgptools-asns`, `--bgptools-user-agent`, `--bgptools-cache-dir`, `--bgptools-output`, `--bgptools-merge`).
- Генератор конфигурации и защищённый SSH-режим применения для Cisco IOS XE (`--target=iosxe`, `--mode=render|apply`, static-origin, VRF-leak sequence, обязательная проверка `known_hosts` и проверка фактического состояния `show`).
- Нативная привязка переменных окружения `GEOROUTE_*` ко всем флагам CLI (с игнорированием пустых опциональных переменных в systemd `EnvironmentFile`) и флаг `--enable-pprof` (выключен по умолчанию).
- Автоматизированный цикл выпусков Release Please + GoReleaser v2 (статические бинарные сборки `linux/amd64` и `linux/arm64`, пакеты `.deb` и `.rpm`, `SHA256SUMS`, SBOM в форматах CycloneDX 1.6 и SPDX 2.3, мультиархитектурные образы `ghcr.io/ioplane/georoute`).
- Анализатор качества репозитория `cmd/repoquality`, проверка утечек горутин `goleak` во всех пакетах и фаззинг-цели Go.

### Исправлено
- Блокировка пустых или повреждённых ответов RIPE Stat и маршрутов по умолчанию `/0` до записи кэша и изменения `frr.conf` или сетов nftables.
- Ограничение распаковки gzip-кэша (32 МиБ), проверка контрольной суммы CRC32, запрет символьных ссылок (`O_NOFOLLOW`) и разрешение перехода на кэш при временных ответах HTTP `408` и `429`.
- Сериализация параллельных страновых инстансов (`georoute@ru`, `georoute@uz`) через общую блокировку `.georoute-frr.lock`, предварительная проверка `vtysh -C` до изменения `nft`, сохранение прав и владельца файла в `atomicWrite` и защита транзакции отката от преждевременной отмены контекста.
- Строгая проверка матрицы `--target` x `--mode`, отсутствие записи lock/cache/`last-success` в режиме `--dry-run`, применение `--run-timeout` к каждому циклу демона и исправление `cover.CanMerge` на совпадающих префиксах.
- Прерывание зависшего SSH-рукопожатия IOS XE по контексту, синхронизация буфера вывода, отклонение эхо-команд `show` при пост-проверке и редактирование строк с паролями в диагностике.

### Безопасность
- Обновление инструментария до Go `1.27.5` (`golang:1.27.5-trixie`), `golangci-lint` `v2.16.0`, `govulncheck` `v1.11.0`, `golang.org/x/crypto` `v0.62.0`, `golang.org/x/sys` `v0.51.0` и `github.com/AOzhogin/healthcheck` `v1.6.0`.
- Отключение `/debug/pprof/` по умолчанию и сокращение набора Linux capabilities в `deploy/systemd/georoute@.service`.

## [2.1.0] - 2026-06-27

### Добавлено
- Режим демона `--refresh-interval` (`GEOROUTE_REFRESH_INTERVAL`) с корректным завершением активного цикла по `SIGTERM`.
- Настраиваемые флаги таймаутов и путей к внешним утилитам (`--http-timeout`, `--frr-reload-timeout`, `--nft-timeout`, `--retry-attempts`, `--retry-base-delay`, `--frr-reload-script`, `--nft-binary`).
- Счётчик Prometheus `georoute_skipped_overlap_total{country}` и идентификатор цикла `run_id` в JSON-логах.

### Изменено
- Синхронное открытие сокета `--http-addr` до запуска рабочего цикла для немедленного завершения при конфликте порта.

## [2.0.0] - 2026-06-27

### Добавлено
- Поддержка произвольных стран через `--country=<ISO2>` с автоматическим выводом имён сетов, маркеров и route-map.
- Пользовательские списки префиксов (`--extras-v4-file`, `--extras-v6-file`), отказоустойчивый gzip-кэш RIPE (`--cache-file`, `--cache-max-age`) и откат `frr.conf` при ошибке `vtysh -C` или `frr-reload.py`.
- Встроенный HTTP-сервер проб и метрик Prometheus (`/live`, `/ready`, `/metrics`) и структурированное логирование `log/slog`.

## [1.0.0] - 2026-06-15

### Добавлено
- Первый выпуск: загрузка префиксов страны из RIPE Stat, минимальная агрегация CIDR, атомарное обновление блока маркеров в `frr.conf` и атомарная замена interval-сетов `inet pbr` в nftables.

[Unreleased]: https://github.com/ioplane/georoute/compare/v2.1.0...HEAD
[2.1.0]: https://github.com/ioplane/georoute/releases/tag/v2.1.0
[2.0.0]: https://github.com/ioplane/georoute/releases/tag/v2.0.0
[1.0.0]: https://github.com/ioplane/georoute/releases/tag/v1.0.0
