---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "reference"
template: "templates/reference.md"
---

# Справочник конфигурации и CLI

Справочник предназначен для операторов, которые настраивают `georoute`. Он описывает все флаги командной строки, переменные окружения `GEOROUTE_*`, адреса HTTP, метрики Prometheus и коды возврата. Используйте его, чтобы выбрать допустимые параметры и найти причину ошибки запуска.

## Приоритет параметров

1. Каждый явный флаг CLI (`--<flag>=<value>`) имеет приоритет над своей переменной окружения.
2. Для неуказанных флагов читаются переменные `GEOROUTE_<FLAG_NAME>` (дефисы заменяются на подчёркивания, верхний регистр). GeoRoute игнорирует пустые значения, кроме `GEOROUTE_CIRCUIT_BREAKER` и `GEOROUTE_CIRCUIT_BREAKER_*`, а также параметров из таблицы «Генерация конфигурации IOS XE».
3. Зависящие от страны имена выводятся автоматически из `--country` (`<CC>` в верхнем регистре, `<cc>` в нижнем).

`--mode` и `--target-mode` задают один режим. Для каждого имени GeoRoute учитывает свою переменную
`GEOROUTE_MODE` или `GEOROUTE_TARGET_MODE`. Если заданы оба имени, значения должны совпадать.
Например, при `--mode=render` и `GEOROUTE_TARGET_MODE=apply` GeoRoute завершает работу с кодом `2`.

Диаграмма показывает порядок, в котором GeoRoute определяет и проверяет параметры.

```mermaid
flowchart TD
    Flags["Явные флаги CLI"] --> Env["Переменные GEOROUTE_* для незаданных флагов"]
    Env --> Early{"Параметры подписи, circuit breaker и HTTP верны?"}
    Early -->|"Нет"| Exit2["Код выхода 2"]
    Early -->|"Да"| Derived["Значения по умолчанию на основе --country"]
    Derived --> Mode{"Источник, цель и режим совместимы?"}
    Mode -->|"Нет"| Exit2
    Mode -->|"Да"| Paths{"Все пути артефактов различаются?"}
    Paths -->|"Нет"| Exit2
    Paths -->|"Да"| Lock["Захватить блокировку страны и начать цикл"]
```

### Пример: конфликт режимов

```bash
GEOROUTE_TARGET_MODE=apply georoute --mode=render --target=file
```

GeoRoute выводит эту ошибку в stderr и завершает работу с кодом `2`:

```text
invalid GEOROUTE_* environment variable: GEOROUTE_TARGET_MODE: invalid startup flag configuration: --mode and --target-mode must agree
```

### Пример: файл окружения

Этот файл запускает демон для одной страны. GeoRoute выводит имена блокировки, кэша и наборов из `GEOROUTE_COUNTRY`:

```ini
GEOROUTE_COUNTRY=UZ
GEOROUTE_REFRESH_INTERVAL=12h
GEOROUTE_HTTP_ADDR=127.0.0.1:9090
GEOROUTE_LOG_FORMAT=json
```

## Проверки при запуске

В режиме одного источника (`--source=ripe` или `--source=ipintel`) не задавайте следующие флаги
и соответствующие переменные `GEOROUTE_*`. Даже явное значение `false` приводит к выходу с кодом `2`.

- `--blocklist-sources`, `--require-dfz-announced`, `--rpki-vrp-source`
- `--asn-catalog`, `--exclude-provider-types`, `--policy-by-provider`

Для списков блокировки IP intelligence используйте `--ipintel-blocklists`.
Для фильтрации по нескольким источникам выберите провайдеров через `--sources`.

До создания файла блокировки и записи данных GeoRoute проверяет, что все пути различаются, включая пути по умолчанию.

- `--frr-conf`, `--lock-file`, `--cache-file`, `--last-success-file`
- `--extras-v4-file`, `--extras-v6-file`, `--gobgp-exclude-file`, `--ocserv-exclude-file`, `--ocserv-mgmt-cidrs` (абсолютный путь), `--manifest-key-file`
- `--target-output` (кроме стандартного вывода `-`), `--bgptools-output`, `--manifest-out`
- Файлы `.ref`, `.blob` и `.georoute-cache.lock` в каталогах `--sources-cache-dir` и `--bgptools-cache-dir`
- Прежние пути `asns.csv` и `table.jsonl` в каталоге `--bgptools-cache-dir`

Оба кэша могут использовать один каталог. GeoRoute резервирует `.georoute-cache.lock` в каждом каталоге кэша.
Для `--lock-file` укажите отдельный файл. GeoRoute отклоняет жёсткие ссылки на файл блокировки кэша
и символические ссылки в путях к каталогам кэша, в том числе перед `..`.

GeoRoute отсчитывает относительные пути от физического рабочего каталога и сравнивает абсолютные пути
после разрешения символических ссылок. Для нового файла программа определяет путь к ближайшему существующему
родительскому каталогу и добавляет недостающие компоненты. GeoRoute отклоняет `..` после отсутствующего каталога.
При совпадении путей GeoRoute указывает оба флага и завершает работу с кодом `2`.
Битые ссылки и ошибки разрешения пути также останавливают запуск.

Если два или более артефакта находятся в одном физическом каталоге, используйте имена файлов
только из символов ASCII. Имена должны различаться без учёта регистра. Правило действует и при
разных путях к одному каталогу. Размещайте `--target-output`, `--manifest-out`, `--manifest-key-file`,
`--last-success-file` и `--bgptools-output` вне каталогов `--sources-cache-dir`, `--bgptools-cache-dir`
и их подкаталогов. Кэш RIPE занимает один файл (`--cache-file`). Другие артефакты можно хранить в его каталоге.

## Основные флаги, выбор страны, FRR и nftables

| Флаг | Переменная окружения | По умолчанию | Назначение |
|---|---|---|---|
| `--version` | — | `false` | Вывести версию сборки и завершиться с кодом 0. |
| `--country` | `GEOROUTE_COUNTRY` | `RU` | Двухбуквенный код ISO-3166 alpha-2 (`^[A-Za-z]{2}$`). |
| `--source` | `GEOROUTE_SOURCE` | `ripe` | Источник префиксов: `ripe`, `ipintel`, `multi` или список провайдеров. |
| `--feed-url` | `GEOROUTE_FEED_URL` | URL RIPE Stat для `<CC>` | HTTPS-адрес `country-resource-list` RIPE Stat. |
| `--frr-conf` | `GEOROUTE_FRR_CONF` | `/etc/frr/frr.conf` | Путь к конфигурации FRR с маркерами блоков. |
| `--frr-reload-mode` | `GEOROUTE_FRR_RELOAD_MODE` | `reload` | Режим применения FRR: `reload`, `incremental` или `none`. |
| `--reload` | `GEOROUTE_RELOAD` | `true` | Применять изменения в демоне FRR при отличии блока. |
| `--frr-reload-script` | `GEOROUTE_FRR_RELOAD_SCRIPT` | `/usr/lib/frr/frr-reload.py` | Путь к `frr-reload.py` (автоопределение `/usr/libexec/frr/frr-reload.py`). |
| `--vtysh-binary` | `GEOROUTE_VTYSH_BINARY` | `/usr/bin/vtysh` | Путь к `vtysh` для проверки `-C` и дельт `incremental`. |
| `--route-map` | `GEOROUTE_ROUTE_MAP` | `MARK-<CC>-EXIT` | Имя route-map в генерируемых строках `network`. |
| `--marker-prefix` | `GEOROUTE_MARKER_PREFIX` | `<CC>-FEED` | Префикс маркеров (`! BEGIN-<STEM>-V4` / `! END-<STEM>-V4`). |
| `--nft` | `GEOROUTE_NFT` | `true` | Атомарно заменять сеты `inet pbr` через `nft -f -`. |
| `--nft-binary` | `GEOROUTE_NFT_BINARY` | `/usr/sbin/nft` | Путь к бинарному файлу `nft`. |
| `--nft-set-v4` | `GEOROUTE_NFT_SET_V4` | `<cc>_v4` | Имя IPv4-сета в таблице `inet pbr` (отличается от v6). |
| `--nft-set-v6` | `GEOROUTE_NFT_SET_V6` | `<cc>_v6` | Имя IPv6-сета в таблице `inet pbr` (отличается от v4). |
| `--lock-file` | `GEOROUTE_LOCK_FILE` | `/run/georoute-<cc>.lock` | Путь к неблокирующему `flock(2)` для конкретного инстанса страны. |
| `--dry-run` | `GEOROUTE_DRY_RUN` | `false` | Проверить и агрегировать фид, вывести выборку без записи на диск и в ядро. Для загрузки файлов нужен свежий кэш. |
| `--force` | `GEOROUTE_FORCE` | `false` | Принудительно применить FRR даже при совпадении `frr.conf`. |

## Кэш, списки extras, IP intelligence и `bgp.tools`

| Флаг | Переменная окружения | По умолчанию | Назначение |
|---|---|---|---|
| `--cache-file` | `GEOROUTE_CACHE_FILE` | `/var/lib/georoute/feed-<cc>.json.gz` | Gzip-кэш ответа RIPE с проверкой CRC32 для резерва при `5xx`/`408`/`429`. |
| `--cache-refresh-ttl` | `GEOROUTE_CACHE_REFRESH_TTL` | `0` | Интервал обновления файлов провайдеров, включая MRT, `bgp.tools` и блоклисты. Ноль задаёт интервал источника. Для RPKI VRP всегда действует `15m`. |
| `--allow-tls12-sources` | `GEOROUTE_ALLOW_TLS12_SOURCES` | `false` | Разрешить TLS 1.2 для старых зеркал RIPE, провайдеров и `bgp.tools`. По умолчанию требуется TLS 1.3. |
| `--cache-max-stale-age` | `GEOROUTE_CACHE_MAX_STALE_AGE` | `168h` | Предельный возраст резервного снимка RIPE и провайдеров, включая RPKI VRP. Ноль отключает резерв. |
| `--cache-max-age` | `GEOROUTE_CACHE_MAX_AGE` | не задан | Устаревший параметр. Положительное значение задаёт оба интервала. |
| `--extras-v4-file` | `GEOROUTE_EXTRAS_V4_FILE` | `""` | Дополнительные IPv4 CIDR оператора (`#` комментарии, <= 1 МиБ, без `/0`). |
| `--extras-v6-file` | `GEOROUTE_EXTRAS_V6_FILE` | `""` | Дополнительные IPv6 CIDR оператора (`#` комментарии, <= 1 МиБ, без `/0`). |
| `--ipintel-url` | `GEOROUTE_IPINTEL_URL` | `""` | Базовый HTTPS URL при `--source=ipintel`. |
| `--ipintel-token-file` | `GEOROUTE_IPINTEL_TOKEN_FILE` | `""` | Обычный файл `0600` с bearer-токеном (перечитывается на каждом цикле). |
| `--ipintel-ca-file` | `GEOROUTE_IPINTEL_CA_FILE` | `""` | Опциональный PEM-файл корневых сертификатов для `--source=ipintel`. |
| `--ipintel-blocklists` | `GEOROUTE_IPINTEL_BLOCKLISTS` | `""` | Список блок-листов через запятую для вычитания из покрытия страны. |
| `--bgptools-asns` | `GEOROUTE_BGPTOOLS_ASNS` | `""` | Номера origin ASN через запятую для сверки с таблицей `bgp.tools`. |
| `--bgptools-user-agent` | `GEOROUTE_BGPTOOLS_USER_AGENT` | `""` | Контактный `User-Agent` (обязан содержать `@` или `https://`). |
| `--bgptools-cache-dir` | `GEOROUTE_BGPTOOLS_CACHE_DIR` | `""` | Выделенный каталог кэша `asns.csv` (по умолчанию `24h`) и `table.jsonl` (по умолчанию `2h`). |
| `--bgptools-output` | `GEOROUTE_BGPTOOLS_OUTPUT` | `""` | Файл префиксов-кандидатов в режиме одного источника. |
| `--bgptools-merge` | `GEOROUTE_BGPTOOLS_MERGE` | `false` | Включать кандидаты `bgp.tools` напрямую в маршрутизируемое покрытие. |

GeoRoute записывает файл кандидатов только после успешного обновления основной цели. При ошибке проверки
или в режиме `--dry-run` прежний файл сохраняется. Только `--bgptools-merge` добавляет кандидатов в набор маршрутов.
При ошибке записи кандидатов цикл завершается с ошибкой, а основная цель сохраняет изменения.

Используйте раздельные параметры или устаревший параметр.
Сочетание устаревшего параметра с любым новым вызывает ошибку запуска, в том числе при сочетании CLI и переменных окружения.
Для одного параметра приоритет имеет CLI. Отрицательные интервалы запрещены.
Программа сначала запрашивает данные RIPE по сети. Если кэш включён и запись ответа не удалась, цикл завершается с ошибкой.
После HTTP `408`, `429`, `5xx` или временного сетевого сбоя GeoRoute может вернуть проверенный снимок.
Возраст отсчитывается от публикации или успешной повторной проверки. Чтение резерва не сбрасывает возраст.
GeoRoute передаёт сохранённый `ETag` в `If-None-Match`, а `Last-Modified` в `If-Modified-Since`.
Ответ `304` требует того же исправного поколения. При его утрате или повреждении обновление завершается ошибкой.
К большей из двух пауз (линейная задержка и `Retry-After` в секундах или в формате даты HTTP) добавляется 1–256 мс.
Если пауза исчерпает `--run-timeout`, GeoRoute пропускает повтор и проверяет доступность резерва.
Ключ кэша провайдера учитывает отпечаток SHA-256 учётных данных.
После замены токена обновите кэш перед запуском с `--dry-run`.

## Автономные мульти-источники, провайдеры с API-ключами и RPKI

Таблица рангов источников и лицензионные требования приведены в [data-sources.md](data-sources.md).

В режиме `--dry-run` для файловых источников используйте локальные файлы или свежие записи кэша.
Если запись отсутствует, устарела или непригодна для чтения, `georoute` завершает работу до скачивания файла.
Запросы без кэширования, например `--bgpkit-collectors`, тоже завершаются ошибкой. Укажите локальный дамп через `--mrt-sources`.
Потоковые запросы к RIPE Stat и поиск ASN через IPinfo по-прежнему работают без записи на диск.

| Флаг | Переменная окружения | По умолчанию | Назначение |
|---|---|---|---|
| `--sources` | `GEOROUTE_SOURCES` | `""` | Провайдеры через запятую: `rir`, `ripe`, `ipinfo`, `iplocate`, `dbip`, `ip2location`, `geofeed`, `mrt`, `bgptools`, `ipintel`. |
| `--sources-cache-dir` | `GEOROUTE_SOURCES_CACHE_DIR` | `/var/lib/georoute/sources` | Обязателен для загрузки файлов, включая загрузки без кэширования. Каждая загрузка использует отдельный закрытый подкаталог `.staging-*` (`0700`). |
| `--rir-registries` | `GEOROUTE_RIR_REGISTRIES` | все 5 RIR | Список RIR через запятую (`ripencc,arin,apnic,lacnic,afrinic`). |
| `--rir-sources` | `GEOROUTE_RIR_SOURCES` | `""` | Локальные пути или HTTPS URL файлов `delegated-*-extended-latest`. |
| `--ipinfo-token-file` | `GEOROUTE_IPINFO_TOKEN_FILE` | `""` | Обычный файл `0600` с токеном IPinfo (`Bearer` авторизация). |
| `--ipinfo-url` | `GEOROUTE_IPINFO_URL` | `ipinfo_lite.csv.gz` | URL или локальный путь базы IPinfo (CSV/CSV.GZ или JSONL/JSON.GZ). |
| `--ipinfo-api-url` | `GEOROUTE_IPINFO_API_URL` | `https://ipinfo.io` | Базовый URL REST API IPinfo для `/AS{asn}` и `/batch`. |
| `--ipinfo-asns` | `GEOROUTE_IPINFO_ASNS` | `""` | Список ASN через запятую для опроса через IPinfo `/AS{asn}` или `/batch`. |
| `--ipinfo-batch-asns` | `GEOROUTE_IPINFO_BATCH_ASNS` | `false` | Добавить все ASN, найденные до отбора маршрутов BGP, к `--ipinfo-asns`. IPinfo использует `GET /AS{asn}/json` для одного ASN или `POST /batch?filter=1` для нескольких ASN. |
| `--iplocate-token-file` | `GEOROUTE_IPLOCATE_TOKEN_FILE` | `""` | Опциональный файл `0600` с ключом IPLocate для коммерческих выгрузок. |
| `--iplocate-country-url` / `--iplocate-asn-url` | `GEOROUTE_IPLOCATE_*_URL` | ежедневные URL | URL или локальные пути ZIP/CSV баз IPLocate IP-to-Country и IP-to-ASN. |
| `--iplocate-allow-open-fallback` | `GEOROUTE_IPLOCATE_ALLOW_OPEN_FALLBACK` | `true` | Переходить на открытые базы IPLocate CC BY 4.0 при ключе без прав download. |
| `--dbip-base-url` / `--dbip-country-url` / `--dbip-asn-url` | `GEOROUTE_DBIP_*` | `download.db-ip.com/free` | Базовый URL или явные пути ежемесячных баз DB-IP Lite. |
| `--ip2location-token-file` | `GEOROUTE_IP2LOCATION_TOKEN_FILE` | `""` | Обычный файл `0600` с download-токеном IP2Location. |
| `--ip2location-db` / `--ip2proxy-db` | `GEOROUTE_IP2LOCATION_DB` / `GEOROUTE_IP2PROXY_DB` | `DB1LITEIPV6` / `""` | Коды баз IP2Location и IP2Proxy или пути к локальным ZIP/CSV. |
| `--geofeed-sources` | `GEOROUTE_GEOFEED_SOURCES` | `""` | Пути или HTTPS URL CSV-файлов RFC 8805 geofeed через запятую. |
| `--mrt-sources` / `--bgpkit-collectors` / `--bgpkit-broker-url` | `GEOROUTE_MRT_SOURCES` / `GEOROUTE_BGPKIT_*` | `""` | Дампы RFC 6396 `TABLE_DUMP_V2` MRT или коллекторы RouteViews/RIPE RIS. |
| `--bgptools-auto-country-asns` | `GEOROUTE_BGPTOOLS_AUTO_COUNTRY_ASNS` | `true` | Фильтровать таблицу `bgp.tools` по найденным ASN страны при пустом `--bgptools-asns`. |
| `--rpki-vrp-source` | `GEOROUTE_RPKI_VRP_SOURCE` | `""` | JSON-файл или URL VRP (Routinator / `rpki-client`) для фильтрации RFC 6811 и AS0. |
| `--asn-catalog` | `GEOROUTE_ASN_CATALOG` | `""` | Опциональный каталог классификации ASN (JSON или CSV). |
| `--blocklist-sources` | `GEOROUTE_BLOCKLIST_SOURCES` | `""` | Пути или HTTPS URL блок-листов CIDR для fail-closed вычитания. |
| `--exclude-provider-types` | `GEOROUTE_EXCLUDE_PROVIDER_TYPES` | `""` | Исключаемые классы провайдеров (`vpn,hosting,cloud,cdn,isp,mobile,enterprise,education`). |
| `--policy-by-provider` | `GEOROUTE_POLICY_BY_PROVIDER` | `false` | Разделять маршруты на политики `201` (ISP), `202` (облака), `203` (CDN) и `block` (VPN). |
| `--gobgp-policy-filter` | `GEOROUTE_GOBGP_POLICY_FILTER` | `""` | Фильтр маршрутизируемых политик (`201,202,203`) перед выдачей в цель. |
| `--require-dfz-announced` | `GEOROUTE_REQUIRE_DFZ_ANNOUNCED` | `false` | Пересекать итоговое покрытие с активными BGP-маршрутами DFZ из `mrt` или `bgptools`. |
| `--exclude-special-use` / `--exclude-documentation` / `--strict-ipv6-global` | `GEOROUTE_EXCLUDE_*` / `GEOROUTE_STRICT_IPV6_GLOBAL` | `false` | Вычитать спецдиапазоны RFC 6890, тестовые префиксы RFC 5737/3849 и адреса вне `2000::/3`. |

## Таймауты, режим демона и наблюдаемость

| Флаг | Переменная окружения | По умолчанию | Назначение |
|---|---|---|---|
| `--run-timeout` | `GEOROUTE_RUN_TIMEOUT` | `5m` | Бюджет времени на один цикл обновления (в oneshot и daemon режимах). |
| `--http-timeout` | `GEOROUTE_HTTP_TIMEOUT` | `60s` | Таймаут одного запроса к RIPE Stat, провайдерам и `bgp.tools`. |
| `--frr-reload-timeout` | `GEOROUTE_FRR_RELOAD_TIMEOUT` | `3m` | Таймаут выполнения `frr-reload.py` или `vtysh -f`. |
| `--nft-timeout` | `GEOROUTE_NFT_TIMEOUT` | `30s` | Таймаут транзакции `nft -f -`. |
| `--retry-attempts` | `GEOROUTE_RETRY_ATTEMPTS` | `3` | Число попыток на запрос к RIPE, провайдеру или `bgp.tools`. |
| `--retry-base-delay` | `GEOROUTE_RETRY_BASE_DELAY` | `2s` | Базовая пауза линейного повтора (`(attempt-1) * delay`). |
| `--refresh-interval` | `GEOROUTE_REFRESH_INTERVAL` | `0` | Интервал внутреннего тикера демона (`0` — однократный запуск). |
| `--http-addr` | `GEOROUTE_HTTP_ADDR` | `""` | Адрес демона, например `127.0.0.1:9090`. По умолчанию HTTP выключен. |
| `--control-plane-http-addr` | `GEOROUTE_CONTROL_PLANE_HTTP_ADDR` | `""` | Адрес HTTPS на loopback. |
| `--control-plane-grpc-addr` | `GEOROUTE_CONTROL_PLANE_GRPC_ADDR` | `""` | Адрес gRPC с TLS на loopback. |
| `--control-plane-uds-path` | `GEOROUTE_CONTROL_PLANE_UDS_PATH` | `""` | Абсолютный путь к сокету Unix для gRPC. |
| `--control-plane-uds-mode` | `GEOROUTE_CONTROL_PLANE_UDS_MODE` | `0600` | Права на сокет Unix (`0600` или `0660`). |
| `--control-plane-state-dir` | `GEOROUTE_CONTROL_PLANE_STATE_DIR` | `""` | Каталог состояния (0700). |
| `--control-plane-audience` | `GEOROUTE_CONTROL_PLANE_AUDIENCE` | `""` | Получатель подписанных запросов. |
| `--control-plane-tls-cert` | `GEOROUTE_CONTROL_PLANE_TLS_CERT` | `""` | Цепочка сертификатов сервера (PEM). |
| `--control-plane-tls-key` | `GEOROUTE_CONTROL_PLANE_TLS_KEY` | `""` | Закрытый ключ TLS (PEM). |
| `--control-plane-client-ca` | `GEOROUTE_CONTROL_PLANE_CLIENT_CA` | `""` | Файл CA для взаимной TLS-аутентификации. |
| `--control-plane-bootstrap-keys` | `GEOROUTE_CONTROL_PLANE_BOOTSTRAP_KEYS` | `""` | Начальные ключи администраторов. |
| `--control-plane-secrets-dir` | `GEOROUTE_CONTROL_PLANE_SECRETS_DIR` | `""` | Каталог секретов автоматизации. |
| `--control-plane-recover-keys` | `GEOROUTE_CONTROL_PLANE_RECOVER_KEYS` | `""` | Заменить ключи администраторов локально и завершить работу. |
| `--enable-pprof` | `GEOROUTE_ENABLE_PPROF` | `false` | Открыть `/debug/pprof/` только на loopback. |
| `--last-success-file` | `GEOROUTE_LAST_SUCCESS_FILE` | `/var/lib/georoute/last-success-<cc>` | Маркер времени успешного цикла для пробы `/ready`. |
| `--ready-max-age` | `GEOROUTE_READY_MAX_AGE` | `24h` | Максимальный возраст `last-success`, после которого `/ready` отдаёт `503`. |
| `--log-format` | `GEOROUTE_LOG_FORMAT` | `text` | Формат логов в stderr: `text` или `json`. |
| `--otlp-endpoint` | `GEOROUTE_OTLP_ENDPOINT` | — | URL коллектора. Используйте HTTPS с TLS 1.3. Для gRPC исключите путь. |
| `--otlp-protocol` | `GEOROUTE_OTLP_PROTOCOL` | `grpc` | Транспорт, grpc или http. |
| `--otlp-ca-file` | `GEOROUTE_OTLP_CA_FILE` | — | Доверенные сертификаты PEM, до 256 КиБ. |
| `--otlp-client-cert-file` | `GEOROUTE_OTLP_CLIENT_CERT_FILE` | — | Цепочка сертификатов клиента PEM, до 64 КиБ. Укажите также ключ. |
| `--otlp-client-key-file` | `GEOROUTE_OTLP_CLIENT_KEY_FILE` | — | Ключ клиента, режим 0600, владелец — пользователь процесса, до 64 КиБ. |
| `--otlp-headers-file` | `GEOROUTE_OTLP_HEADERS_FILE` | — | Файл key=value, режим 0600, владелец — пользователь процесса, до 4 КиБ. |
| `--otlp-insecure` | `GEOROUTE_OTLP_INSECURE` | `false` | Обязателен для HTTP без шифрования. Несовместим с HTTPS и файлами TLS. |
| `--otlp-timeout` | `GEOROUTE_OTLP_TIMEOUT` | `5s` | Время ожидания экспорта от 100 мс до 60 с. |
| `--otlp-metric-interval` | `GEOROUTE_OTLP_METRIC_INTERVAL` | `30s` | Интервал экспорта метрик от 1 с до 1 ч. |
| `--otlp-queue-size` | `GEOROUTE_OTLP_QUEUE_SIZE` | `256` | Ёмкость каждой очереди спанов и записей журнала от 16 до 4096. |
| `--otlp-service-name` | `GEOROUTE_OTLP_SERVICE_NAME` | `georoute` | Имя сервиса в ресурсе, от 1 до 128 печатных символов ASCII. |
| `--log-level` | `GEOROUTE_LOG_LEVEL` | `info` | Уровень логирования: `debug`, `info`, `warn` или `error`. |

Доступны HTTP/REST и gRPC поверх TLS 1.3, а также gRPC через UDS. По умолчанию все три сервера отключены. Операторский CLI [`grctl`](specs/grctl-cli.md) (#60, #61) доступен в ветке `main`.

Задайте положительный `--refresh-interval`, каталог `--control-plane-state-dir` и значение `--control-plane-audience`. Для `--control-plane-http-addr` и `--control-plane-grpc-addr` укажите адреса loopback. Для каждого TCP-сервера нужны `--control-plane-tls-cert` и `--control-plane-tls-key`. При первом запуске укажите `--control-plane-bootstrap-keys`. Для обязательной проверки сертификатов клиентов укажите `--control-plane-client-ca`. Размещайте ключи автоматизации в `--control-plane-secrets-dir`.

Для работы только через UDS укажите абсолютный путь без символических ссылок в `--control-plane-uds-path`. Файлы TLS не нужны. В Linux и Darwin UID клиента должен совпадать с эффективным UID демона даже при `--control-plane-uds-mode=0660`. Подписывайте каждый запрос. Все серверы используют общие ключи, лимиты запросов и записи идемпотентности.

Для непустого `--http-addr` укажите порт и положительный `--refresh-interval`. При разовом запуске опустите адрес.
Для `--enable-pprof` укажите адрес из `127.0.0.0/8`, `[::1]` или точное имя `localhost` с числовым портом.
GeoRoute заменяет `localhost` на `127.0.0.1` без DNS.
Пустой адрес, привязка ко всем интерфейсам и другие имена запрещены.
При неверном сочетании флагов процесс завершается с кодом `2` до первого цикла.

## Circuit breaker

| Флаг | Переменная окружения | По умолчанию | Назначение |
|---|---|---|---|
| `--circuit-breaker` | `GEOROUTE_CIRCUIT_BREAKER` | `false` | Включает защиту для выбранной цели. |
| `--circuit-breaker-state-dir` | `GEOROUTE_CIRCUIT_BREAKER_STATE_DIR` | `/var/lib/georoute/circuit-breaker` | Каталог, где хранится один файл baseline на ключ. |
| `--circuit-breaker-max-drop-ratio` | `GEOROUTE_CIRCUIT_BREAKER_MAX_DROP_RATIO` | `1/10` | Наибольшая допустимая доля удалённых адресов в пределах `[0, 1]`. |
| `--circuit-breaker-max-churn-ratio` | `GEOROUTE_CIRCUIT_BREAKER_MAX_CHURN_RATIO` | `""` | Наибольшая допустимая доля изменённых адресов. Пустое значение отключает предел. |
| `--circuit-breaker-max-baseline-age` | `GEOROUTE_CIRCUIT_BREAKER_MAX_BASELINE_AGE` | `0` | Наибольший допустимый возраст baseline. Значение `0` отключает предел. |
| `--circuit-breaker-cold-start` | `GEOROUTE_CIRCUIT_BREAKER_COLD_START` | `fail` | Поведение без baseline: `seed` или `fail`. |
| `--circuit-breaker-override` | `GEOROUTE_CIRCUIT_BREAKER_OVERRIDE` | `false` | Фиксирует заблокированного кандидата и сохраняет причину в логах и метриках. |

Задавайте зависимые параметры только при включённой защите. Указывайте точные доли `num/den`.
Пустая доля изменений отключает этот предел. Задайте каталогу состояния права `0700`.
Храните артефакты и ключи вне этого каталога. Каталоги кэша и состояния не должны совпадать или содержать друг друга.
Используйте `--circuit-breaker-override` только с `--refresh-interval=0`. При несовместимых настройках программа возвращает код `2`.
Флаг `--force` влияет только на повторное применение конфигурации FRR.

См. [создание и восстановление baseline](circuit-breaker.md) и [логи решений и метрики](observability.md).

## Целевые адаптеры, манифесты GoBGP, сравнение CIDR и Cisco IOS XE

| Флаг | По умолчанию | Целевой режим | Назначение |
|---|---|---|---|
| `--target` | `frr` | `frr`, `file`, `gobgp-feed`, `iosxe`, `ocserv` | Выбор целевого адаптера. |
| `--mode` / `--target-mode` | `apply` | `frr`: `apply`; `file`/`gobgp-feed`/`ocserv`: `render`; `iosxe`: `render\|apply` | Режим работы (проверяется fail-closed при старте). |
| `--target-output` | `-` | цели `render` | Путь к файлу. Для stdout укажите `-` только без `--manifest-out`. |
| `--gobgp-community` | `""` | `gobgp-feed` | Канонические BGP community `uint16:uint16` через запятую. |
| `--gobgp-local-pref` | `""` | `gobgp-feed` | Десятичное `uint32` значение `local_pref`. |
| `--gobgp-next-hop` | `""` | `gobgp-feed` | IPv4 или IPv6 next-hop, согласованный с `--gobgp-family`. |
| `--gobgp-family` | `all` | `gobgp-feed` | Фильтр адресного семейства: `all`, `ipv4` или `ipv6`. |
| `--gobgp-exclude-file` | `""` | `gobgp-feed` | Обязательный список защищённых CIDR для вычитания. |
| `--manifest-out` | `""` | `gobgp-feed`, `ocserv` | Путь к подписанному манифесту. |
| `--manifest-key-file` | `""` | подпись / проверка | Файл `0600` с 64 hex-символами ключа (приоритетнее `GEOROUTE_MANIFEST_KEY_HEX`). |
| `--verify-manifest` / `--verify-feed` | `""` | офлайн-проверка | Проверить подлинность фида по манифесту и завершиться. |
| `--diff-prev` / `--diff-next` / `--max-drop-ratio` | `""` | офлайн-сравнение | Вывести канонический JSON разности CIDR и проверить порог потерь `num/den`. |
| `--iosxe-prefix-list` / `--iosxe-route-map` | производные | `iosxe` | Имена объектов `ip prefix-list` (`PL-GEOROUTE-<CC>-V4`) и `route-map` IOS XE. |
| `--iosxe-replace-prefix-list` | `false` | `iosxe` | Удалять каждый выбранный список перед его созданием. |
| `--iosxe-route-map-seq` / `--iosxe-route-map-deny-seq` | `10` / `9999` | `iosxe` | Номера `permit` и `deny` правил в `route-map` (`permit < deny`). |
| `--iosxe-static-next-hop` / `--iosxe-bgp-as` | `""` | `iosxe` | Генерация `ip route` и блока `redistribute static` в BGP. |
| `--iosxe-static-route-map` / `--iosxe-static-route-name` / `--iosxe-static-tag` | производные / `0` | `iosxe` | Имя route-map статики, имя маршрута и числовой тег. |
| `--iosxe-vrf-leak-route-map` / `--iosxe-vrf-leak-route-map-seq` | `""` / `20` | `iosxe` | Опциональное правило `permit` для импорта маршрутов в VRF. |
| `--iosxe-apply-max-prefixes` | `100` | `iosxe` (`apply`) | Защитный предел числа IPv4-префиксов при применении по SSH. |
| `--iosxe-ssh-host` / `--iosxe-ssh-port` / `--iosxe-ssh-user` | `""` / `22` / `""` | `iosxe` | Адрес, порт и пользователь SSH маршрутизатора IOS XE. |
| `--iosxe-ssh-key-file` / `--iosxe-known-hosts-file` | `""` | `iosxe` (`apply`) | Обязательный ключ `0600` и файл `known_hosts` для проверки ключа узла. |
| `--iosxe-ssh-timeout` / `--iosxe-save-config` | `30s` / `false` | `iosxe` (`apply`) | Таймаут SSH-сессии и сохранение `write memory` после пост-проверки. |
| `--iosxe-revert-timer` / `GEOROUTE_IOSXE_REVERT_TIMER` | `5` | `iosxe` (`apply`) | Таймер автоматического отката в минутах, от 1 до 120. |
| `--iosxe-unsafe-no-revert-timer` / `GEOROUTE_IOSXE_UNSAFE_NO_REVERT_TIMER` | `false` | `iosxe` (`apply`) | Аварийное отключение отката. Не задавайте вместе с таймером. |

### Профиль ocserv

Укажите `--target=ocserv --mode=render`. См. [спецификацию профиля](specs/ocserv-split-tunnel.md).

| Флаг | Переменная окружения | По умолчанию | Ограничение | Назначение |
|---|---|---|---|---|
| `--ocserv-group` | `GEOROUTE_OCSERV_GROUP` | `""` | Обязателен. `^[a-z0-9][a-z0-9._-]{0,63}$` | Задаёт имя группы |
| `--ocserv-family` | `GEOROUTE_OCSERV_FAMILY` | `all` | `all`, `ipv4` или `ipv6` | Выбирает семейства адресов |
| `--ocserv-exclude-file` | `GEOROUTE_OCSERV_EXCLUDE_FILE` | `""` | Обязателен. Непустой файл канонических CIDR | Задаёт множество `exclude` |
| `--ocserv-mgmt-cidrs` | `GEOROUTE_OCSERV_MGMT_CIDRS` | `""` | Канонические CIDR через запятую или абсолютный путь к файлу | Задаёт множество `mgmt` |
| `--ocserv-max-routes` | `GEOROUTE_OCSERV_MAX_ROUTES` | Нет | Обязательное целое число больше `0` | Ограничивает общее число строк `route =` |
| `--ocserv-max-no-routes` | `GEOROUTE_OCSERV_MAX_NO_ROUTES` | `64` | Целое число больше `0` | Ограничивает общее число строк `no-route =` |

### GoBGP Schema v2

Для публикации задайте `--target=gobgp-feed`, `--mode=render`, `--gobgp-local-pref` и `--gobgp-exclude-file`. Вместо `--gobgp-community` и `--gobgp-next-hop` используйте параметры [Schema v2](specs/gobgp-feed-schema-v2.md).

| Флаг | Переменная | Правило |
|---|---|---|
| `--gobgp-schema-version` | `GEOROUTE_GOBGP_SCHEMA_VERSION` | По умолчанию `1`, Schema v2 = `2` |
| `--gobgp-format` | `GEOROUTE_GOBGP_FORMAT` | По умолчанию `json`, `ndjson` только для v2 |
| `--gobgp-community-asn` | `GEOROUTE_GOBGP_COMMUNITY_ASN` | Обязательный ASN `1..65534` |
| `--gobgp-next-hop-v4` | `GEOROUTE_GOBGP_NEXT_HOP_V4` | Обязателен для `ipv4` и `all` |
| `--gobgp-next-hop-v6` | `GEOROUTE_GOBGP_NEXT_HOP_V6` | Обязателен для `ipv6` и `all` |
| `--gobgp-policy-next-hops` | `GEOROUTE_GOBGP_POLICY_NEXT_HOPS` | По одному адресу на политику и публикуемое семейство, например `202=192.0.2.1,203=2001:db8::1` |

RIPE назначает политику `201`. Фильтр `--gobgp-policy-filter` сохраняет выбранные пустые группы. При использовании Schema v2 с одним источником и дополнительными префиксами (extras) фильтр `--gobgp-policy-filter` должен включать политику `201`. Для сравнения двух фидов используйте [офлайн-сравнение](manifest-and-diff.md).

### Публикация подписанного фида GoBGP

При использовании `--manifest-out` укажите в `--target-output` отдельный файл. Если путь пропущен или задан как `-`,
GeoRoute завершится с кодом `2` до записи файлов и вывода в stdout. Для каждой пары используйте один процесс
публикации или общий `--lock-file`. Для отката каталог фида должен поддерживать жёсткие ссылки.
Фид и манифест могут находиться в разных каталогах.

Перед импортом запустите `--verify-manifest` вместе с `--verify-feed`. Если проверка во время обновления
завершилась ошибкой, отбросьте прочитанные данные и повторите проверку всей пары после публикации.
Импортируйте только проверенный снимок. См. [публикацию и восстановление](security/threat-model.md).

### Генерация конфигурации IOS XE

Для IPv6 и обоих семейств используйте `--mode=render`. До #31 применение по SSH (`--mode=apply`) доступно только для IPv4.
При выборе `ipv6` или `all` в режиме применения программа завершится с кодом `2` до подключения.

| Флаг | Переменная окружения | По умолчанию | Назначение |
|---|---|---|---|
| `--iosxe-family` | `GEOROUTE_IOSXE_FAMILY` | `ipv4` | Семейства для генерации — `ipv4`, `ipv6`, `all`. |
| `--iosxe-prefix-list-v6` | `GEOROUTE_IOSXE_PREFIX_LIST_V6` | `PL-GEOROUTE-<CC>-V6` | Имя списка IPv6. |
| `--iosxe-route-map-v6` | `GEOROUTE_IOSXE_ROUTE_MAP_V6` | `RM-GEOROUTE-<CC>-V6-OUT` | Исходящая route-map IPv6. |
| `--iosxe-static-next-hop-v6` | `GEOROUTE_IOSXE_STATIC_NEXT_HOP_V6` | `""` | Глобальный одноадресный IPv6-адрес без зоны для `ipv6 route`. |
| `--iosxe-static-route-map-v6` | `GEOROUTE_IOSXE_STATIC_ROUTE_MAP_V6` | `RM-GEOROUTE-<CC>-V6-STATIC` | Политика перераспределения статических маршрутов IPv6. |
| `--iosxe-static-route-name-v6` | `GEOROUTE_IOSXE_STATIC_ROUTE_NAME_V6` | `GEOROUTE_<CC>_V6` | Имя статических маршрутов IPv6. |
| `--iosxe-vrf-leak-route-map-v6` | `GEOROUTE_IOSXE_VRF_LEAK_ROUTE_MAP_V6` | `""` | Имя route-map для импорта IPv6 в VRF. |
| `--iosxe-exclude-file` | `GEOROUTE_IOSXE_EXCLUDE_FILE` | `""` | Файл с исключениями IPv4 и IPv6. |
| `--iosxe-mgmt-cidrs` | `GEOROUTE_IOSXE_MGMT_CIDRS` | `""` | Сети управления через запятую или абсолютный путь к файлу. |

Не задавайте пустые значения для параметров из таблицы. В каждом файле укажите хотя бы одну сеть в канонической записи CIDR, по одной на строку.
GeoRoute исключает эти сети и IP-адрес из `--iosxe-ssh-host` (`/32` или `/128`) до генерации и проверки circuit breaker.
Для имени DNS укажите сети управления явно в `--iosxe-mgmt-cidrs`.

Используйте разные имена объектов для IPv4 и IPv6. Для каждого непустого семейства GeoRoute создаёт свой список с завершающим запретом.
Флаг `--iosxe-replace-prefix-list` добавляет команду удаления перед каждым списком.
При заданном `--iosxe-bgp-as` один блок BGP содержит отдельные секции для выбранных непустых семейств.

### Применение и проверка конфигурации IOS XE

Выделите отдельные имена списка префиксов и статических маршрутов для каждого набора префиксов.
GeoRoute удаляет устаревшие маршруты с этим именем. При отключении статического next hop он удаляет все маршруты с этим именем.
После смены имени старые маршруты остаются без управления.
Запланируйте окно обслуживания и исключите одновременные изменения. Применение по SSH поддерживает только IPv4.
По умолчанию включена транзакция. Настройте `archive` на маршрутизаторе IOS XE.
После чтения конфигурации GeoRoute выполняет `show archive` и `show archive config rollback timer`.
GeoRoute поддерживает два формата `show archive` в IOS XE 17.x.

- Ровно одна строка `The next archive file will be named <scheme>:<name>` обязательна.
  Схема содержит один или несколько символов из набора `[A-Za-z0-9_-]`.
  Имя или путь после двоеточия не может быть пустым или содержать пробельные и управляющие символы.
- Локальный архив может выводить `The maximum archive configurations allowed is 10.`.
  В формате Configuration Versioning и для удалённых архивов эта строка может отсутствовать.
  Если строка есть, лимит должен быть положительным десятичным целым числом с точкой в конце.
  Повтор любого поля, даже с отступом, блокирует применение.

Команда `show archive config rollback timer` должна вернуть ровно одну строку состояния
`%No Rollback Confirmed Change pending`. Варианты без `%` или с пробелом после `%` недопустимы.
GeoRoute отклоняет ответ с признаками активного таймера, сообщением `Archive feature not enabled`
или другой диагностикой, начинающейся с `%`, `[Failed]` или `Failed`.

GeoRoute начинает с `configure terminal revert timer N`. При сбое SSH или отказе CLI во время применения
GeoRoute оставляет таймер без изменений. Он может принадлежать другому оператору.
По истечении таймера маршрутизатор откатывает неподтверждённые изменения.
Только если применение прошло успешно, а проверка конфигурации завершилась ошибкой, GeoRoute пытается выполнить
`configure revert now` в течение пяти секунд. Общий срок применения, проверки, подтверждения и обеих итоговых проверок
заканчивается за 15 секунд до истечения таймера. Более ранний срок цикла имеет приоритет.

Только в аварийной ситуации включите `--iosxe-unsafe-no-revert-timer`.
GeoRoute выдаст предупреждение и выполнит `configure terminal` без проверки архива, таймера и подтверждения.
При сбое изменения могут остаться в текущей конфигурации. Независимая проверка остаётся обязательной.

1. GeoRoute читает текущую конфигурацию по SSH. Ошибка в управляемом списке прерывает операцию до внесения изменений.
   Каждая запись должна содержать уникальный положительный номер, действие `permit` или `deny` и сеть IPv4.
   Только завершающий запрет из кандидата допускает `le 32`. Если список содержит устаревшие записи, GeoRoute создаёт его заново.
   Флаг замены принудительно пересоздаёт список. Режим рендеринга без подключения не удаляет устаревшие маршруты.
2. GeoRoute удаляет устаревшие именные маршруты и применяет конфигурацию.
   Затем он повторно читает конфигурацию в отдельной сессии SSH. Эхо команд не подтверждает изменение.
   Ответ должен завершаться строкой `end`.
3. GeoRoute сверяет каждый префикс, номер правила, завершающий запрет, именной маршрут, next hop и тег с кандидатом.
   При заданном статическом next hop или BGP должны совпадать все правила и подкоманды статической route-map.
   В исходящей route-map и в route-map для VRF GeoRoute проверяет обязательные правила и допускает дополнительные.
   Для указанного ASN проверка требует перераспределения статических маршрутов через статическую route-map в семействе IPv4.
4. После успешной проверки GeoRoute выполняет `configure confirm` в пределах срока транзакции.
   В отдельных сеансах SSH GeoRoute проверяет, что таймер неактивен, и повторно сверяет текущую конфигурацию с кандидатом.
   При ошибке или неопределённом результате GeoRoute пропускает сохранение и не обновляет базовое состояние circuit breaker.
5. Флаг `--iosxe-save-config` разрешает `write memory` после обеих итоговых проверок или после проверки в аварийном режиме.
   Последняя строка ответа должна содержать только `[OK]`.
   Если видны приглашения CLI или эхо команд, `write memory` должно предшествовать `[OK]`.
   Строка диагностики, которая начинается с `%`, останавливает операцию. Символ `%` внутри описания допустим.

В каждой сессии SSH общий лимит stdout и stderr составляет 8 МиБ. Превышение лимита прерывает операцию.
Таймаут по умолчанию 30s охватывает подключение, открытие канала, запрос PTY, запуск оболочки и выполнение команд.
Если срок выполнения цикла истекает раньше, сессия завершается вместе с циклом.

## Метрики Prometheus и коды возврата

Если HTTP-сервер не может открыть порт или аварийно останавливается, GeoRoute отменяет работу и завершается с кодом `1`.
При ошибке записи `last-success` цикл завершается с ошибкой, а значение `georoute_last_success_unixtime` не меняется.
Разовый запуск завершается с кодом `1`. Демон повторяет цикл по расписанию.

С `--http-addr` демон обслуживает три HTTP-пробы.

- `/live` возвращает `200` с момента запуска, включая ошибки источника, цикла и записи маркера. Проба возвращает `503` только при остановке HTTP-сервера.
- `/ready` и `/readyz` возвращают `200` только после успешного цикла в текущем процессе при свежем маркере `last-success`.
  До первого успеха и при остановке сервера обе пробы возвращают `503`. То же происходит, если маркер отсутствует, недействителен или устарел.
  После ошибки цикла или записи маркера обе пробы возвращают `503` до следующего успешного цикла, даже если маркер ещё свежий.

На `/metrics` демон публикует следующие метрики Prometheus.

- `georoute_runs_total{country, result}` (`success` | `error`)
- `georoute_provider_cache_stale_total{provider}` — число выданных просроченных снимков без учёта успешных повторных проверок
- `georoute_fetches_total{country, source, result}` (`fresh` | `cache` | `ipintel`)
- `georoute_circuit_breaker_trips_total{country, target, family, policy, reason}`
- `georoute_nft_applies_total{country, result}`
- `georoute_frr_reloads_total{country, result}` (`success` | `error` | `rolled_back`)
- `georoute_skipped_overlap_total{country}` и `georoute_degraded_sources_total{country, source, reason}`
- `georoute_prefixes{country, family, source}` (`ripe` | `ipintel` | `extras` | `merged`)
- `georoute_last_success_unixtime{country}` и `georoute_cache_age_seconds{country}`
- гистограммы `georoute_run_duration_seconds{country, result}`, `georoute_fetch_duration_seconds`, `georoute_nft_apply_duration_seconds`, `georoute_frr_reload_duration_seconds`

GeoRoute возвращает `0` при успехе, `1` при ошибке выполнения, обработки артефактов или проверки политики
и `2` при ошибке синтаксиса CLI, чтения переменных окружения или проверки конфигурации при запуске.
