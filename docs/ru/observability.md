---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "reference"
template: "templates/reference.md"
---

# Справочник наблюдаемости

Справочник предназначен для операторов, которые следят за работой `georoute`. Он перечисляет пробы HTTP, метрики Prometheus и поля структурированного журнала. Используйте его, чтобы настроить оповещения и найти причину сбоя цикла или срабатывания circuit breaker.

## Поток сигналов

Входящий сервер HTTP доступен только в режиме демона. Для него нужны `--http-addr` и положительный `--refresh-interval`. Журнал записывается в stderr во всех режимах.

```mermaid
sequenceDiagram
    participant C as Цикл обновления
    participant M as Маркер last-success
    participant H as Сервер HTTP
    participant P as Prometheus или проба
    participant L as slog в stderr
    participant O as OTLP
    C->>L: Записать события с run_id, trace_id, span_id, country
    C-->>O: Спаны и метрики
    L-->>O: Записи после удаления секретов
    alt Цикл успешен
        C->>M: Атомарно заменить отметку времени
        C->>H: Установить состояние успешного цикла
    else Ошибка цикла или записи маркера
        C->>H: Установить состояние ошибки
    end
    P->>H: GET /live
    H-->>P: 200 до остановки сервера
    P->>H: GET /ready
    H->>M: Прочитать возраст маркера
    alt Последний цикл успешен и возраст в пределах ready-max-age
        H-->>P: 200
    else Иначе
        H-->>P: 503
    end
    P->>H: GET /metrics
    H-->>P: Текст Prometheus или OpenMetrics с exemplars
```

## Экспорт OpenTelemetry

Без `--otlp-endpoint` процесс не создаёт провайдеры, очереди и соединения OTLP.
В разовом режиме и в демоне OTLP/gRPC и OTLP/HTTP передают трассировки, метрики и журналы в формате Protobuf с gzip.
Для gRPC задайте только схему и узел с необязательным портом. Для HTTP процесс добавляет к пути `/v1/traces`, `/v1/metrics` и `/v1/logs`. Перенаправления отключены.

Спан `georoute.cycle` связывает `georoute.fetch` и `georoute.target`.
Журналы содержат `run_id` и идентификаторы W3C `trace_id` и `span_id`. OTLP передаёт те же идентификаторы в полях протокола.
Exemplar OpenMetrics содержит `trace_id` и `span_id`. Экспорт метрик сохраняет имена и метки Prometheus.
Ресурс содержит `service.name` и версию сборки `service.version`, если она известна.

Используйте TLS 1.3. Чтобы ограничить доверие, укажите пакет CA в PEM. Для mTLS задайте сертификат и ключ вместе.
Ключ и файл заголовков должны принадлежать пользователю процесса и иметь режим 0600. Символические ссылки запрещены.
Запишите по одной паре `key=value` на строку. Пустые строки и комментарии с `#` пропускаются.
Обработчик удаляет токены авторизации, закрытые ключи PEM и значения секретных атрибутов до экспорта.
При `http://` нужен `--otlp-insecure`. Заголовки тогда идут открытым текстом. См. [параметры](configuration.md).

```bash
georoute --country=DE --dry-run --otlp-endpoint=https://192.0.2.10:4317 --otlp-ca-file=/etc/georoute/ca.pem --otlp-headers-file=/etc/georoute/headers
georoute --country=DE --dry-run --otlp-protocol=http --otlp-endpoint=https://192.0.2.10:4318/ingest --otlp-ca-file=/etc/georoute/ca.pem
```

Очереди спанов и журнала вмещают по 256 записей по умолчанию. При переполнении процесс теряет записи без ожидания.
Пакет содержит до 64 записей. Интервал отправки не превышает 2 с. Период сбора метрик по умолчанию составляет 30 с.
Ошибка конфигурации даёт код 2. Недоступность коллектора не меняет результат маршрутизации.
При завершении процесс ждёт не более 5 с или заданного тайм-аута экспорта, если он меньше, и предупреждает о сбое.

## Проверка ресурсов (cgroup v2)

Linux arm64, отдельный контейнер Docker на строку, `--memory=256m --cpus=0.5`.
Для каждого запуска используйте файл с одной строкой `192.0.2.0/24,DE,,,`, `--country=DE --sources=geofeed --geofeed-sources=/tmp/feed.csv --target=file --mode=render --target-output=/tmp/routes --refresh-interval=200ms --http-addr=localhost:9090`.
Для повторной проверки добавьте ко всем запускам `--lock-file=/tmp/lock --last-success-file=/tmp/success --sources-cache-dir=/tmp/cache`.
Запустите коллектор в отдельном контейнере. Для GeoRoute задайте `--network=container:<collector>`, чтобы оба процесса использовали общий loopback. Оставьте порт 4399 закрытым.

| Режим | Дополнительные параметры CLI |
|---|---|
| Выключен | Без параметров OTLP |
| gRPC доступен | `--otlp-protocol=grpc --otlp-endpoint=http://localhost:4317 --otlp-insecure --otlp-timeout=500ms --otlp-metric-interval=1s` |
| HTTP доступен | `--otlp-protocol=http --otlp-endpoint=http://localhost:4318 --otlp-insecure --otlp-timeout=500ms --otlp-metric-interval=1s` |
| gRPC отказ | `--otlp-protocol=grpc --otlp-endpoint=http://localhost:4399 --otlp-insecure --otlp-timeout=500ms --otlp-metric-interval=1s` |
| HTTP отказ | `--otlp-protocol=http --otlp-endpoint=http://localhost:4399 --otlp-insecure --otlp-timeout=500ms --otlp-metric-interval=1s` |

Перед каждым запуском обнулите счётчики тестового коллектора. Для двух доступных адресов декодируйте сообщения Protobuf после распаковки gzip. Для HTTP проверяйте `/v1/traces`, `/v1/metrics` и `/v1/logs` отдельно. Для gRPC проверяйте вызовы `Export` сервисов `TraceService`, `MetricsService` и `LogsService`. После остановки GeoRoute каждый запуск должен дать хотя бы один спан, одну метрику и одну запись журнала.

| Режим | memory.peak, байт | VmHWM, КиБ | usage_usec | Время, мкс | CPU | Медиана, мс | p95, мс | Циклы |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Выключен  | 40235008 | 27840 | 565961 | 3829344 | 14.780% | 5.735544 | 7.886490 | 20/20 |
| gRPC доступен | 24113152 | 31600 | 689305 | 3819979 | 18.045% | 6.326275 | 8.123407 | 20/20 |
| HTTP доступен | 26529792 | 34368 | 604436 | 3832297 | 15.772% | 6.331754 | 7.809448 | 20/20 |
| gRPC отказ | 21577728 | 31080 | 574952 | 3830368 | 15.010% | 6.518755 | 7.280154 | 20/20 |
| HTTP отказ | 25694208 | 32864 | 621858 | 3838886 | 16.199% | 6.142775 | 9.264662 | 20/20 |

Опрашивайте `/metrics` каждые 15 мс. При каждом приросте счётчика на единицу проверьте маршрут и запишите разность значений `georoute_run_duration_seconds_sum`.
Медиана усредняет 10-е и 11-е значения упорядоченной выборки, p95 берёт 19-е.
Считайте `VmHWM` из `/proc/<pid>/status` перед SIGTERM. Все пять процессов завершились с кодом 0. Тесты с goleak проверяют утечки отдельно.
Счётчики `/sys/fs/cgroup/memory.peak` и `cpu.stat` включают измеритель. Коллектор работает в отдельном контейнере.
CPU равен приросту `usage_usec`, делённому на время от запуска до выхода. Среднее ниже `CPUQuota=50%`.
Пик памяти ниже `MemoryHigh=128M` и `MemoryMax=256M`. Порог 128M служит ориентиром. Замер не охватывает полные таблицы маршрутов и применение FRR.

Размеры файлов Linux в байтах до и после изменения относительно `088c56bfbc2fb923508d12b4f98fb6cae747f0f5`, `CGO_ENABLED=0`, `go build -trimpath -buildvcs=false -ldflags="-s -w -buildid="`.

| Файл | До | После | Разница |
|---|---:|---:|---:|
| georoute amd64 | 18686076 | 23277692 | +4591616 |
| georoute arm64 | 17301628 | 21561468 | +4259840 |
| grctl amd64 | 15474812 | 15474812 | 0 |
| grctl arm64 | 14418044 | 14418044 | 0 |

## Адреса HTTP

| Адрес | `200` | `503` |
|---|---|---|
| `/live` | С момента запуска, в том числе при ошибках источника, цикла и маркера | Только при остановке сервера HTTP |
| `/ready`, `/readyz` | После успешного цикла в этом процессе при свежем маркере `last-success` | До первого успеха, после ошибки цикла, при остановке, а также если маркер отсутствует, недействителен или устарел |
| `/metrics` | Метрики Prometheus | При остановке сервера HTTP |
| `/debug/pprof/` | Только с `--enable-pprof` на адресе loopback | При остановке сервера HTTP |

`--ready-max-age` (по умолчанию `24h`) задаёт предельный возраст маркера. После ошибки цикла `/ready` и `/readyz` возвращают `503` до следующего успешного цикла, даже при свежем маркере. `/live` возвращает `200` до остановки сервера HTTP. При остановке все три пробы возвращают `503`.

## Метрики

Метка `country` содержит строчные буквы. Метка `result` принимает значение `success` или `error`, если в таблице не указано другое.

| Метрика | Тип | Метки | Значение |
|---|---|---|---|
| `georoute_runs_total` | Counter | `country`, `result` | Полные циклы по результату |
| `georoute_fetches_total` | Counter | `country`, `source`, `result` | Попытки загрузки фида. Источник: `fresh`, `cache`, `ipintel` или имя провайдера |
| `georoute_nft_applies_total` | Counter | `country`, `result` | Попытки замены наборов `nft` |
| `georoute_frr_reloads_total` | Counter | `country`, `result` | Вызовы применения или перезагрузки FRR. Возможен также результат `rolled_back` |
| `georoute_skipped_overlap_total` | Counter | `country` | Пропущенные запуски, когда предыдущий цикл ещё работал |
| `georoute_degraded_sources_total` | Counter | `country`, `source`, `reason` | Ошибки необязательного обогащения, которые не остановили цикл |
| `georoute_provider_cache_stale_total` | Counter | `provider` | Проверенные устаревшие снимки, выданные после временных сбоев источника |
| `georoute_circuit_breaker_trips_total` | Counter | `country`, `target`, `family`, `policy`, `reason` | Срабатывания circuit breaker, включая override |
| `georoute_prefixes` | Gauge | `country`, `family`, `source` | Префиксы в последнем агрегированном наборе. Семейство: `v4` или `v6` |
| `georoute_last_success_unixtime` | Gauge | `country` | Время Unix последнего успешного цикла |
| `georoute_cache_age_seconds` | Gauge | `country` | Возраст кэша фида RIPE на диске |
| `georoute_run_duration_seconds` | Histogram | `country`, `result` | Длительность полного цикла |
| `georoute_fetch_duration_seconds` | Histogram | `country`, `source` | Длительность загрузки фида с повторами и резервом |
| `georoute_nft_apply_duration_seconds` | Histogram | `country` | Длительность замены наборов `nft` |
| `georoute_frr_reload_duration_seconds` | Histogram | `country` | Длительность перезагрузки FRR или инкрементального вызова `vtysh` |

По этому же адресу доступны метрики среды Go, процесса и сборки из клиента Prometheus.

### OpenMetrics 1.0

Заголовок `Accept` задаёт формат ответа `/metrics`. Обычные клиенты получают `text/plain; version=0.0.4` без exemplars.
Клиенты OpenMetrics получают `application/openmetrics-text; version=1.0.0; charset=utf-8`. Ответ завершается строкой `# EOF`.

GeoRoute добавляет exemplar с `trace_id` и `span_id` к счётчикам и бакетам гистограмм длительности циклов, загрузок, обновлений nft и перезагрузок FRR.
Exemplar связывает измерение с журналом цикла без дополнительной метки временного ряда.
Если идентификатор трассировки отсутствует или некорректен, GeoRoute записывает измерение без exemplar.

### Счётчик срабатываний circuit breaker

Демон публикует `georoute_circuit_breaker_trips_total{country,target,family,policy,reason}` на `/metrics`.

- Каждый сработавший ключ увеличивает счётчик один раз за цикл, включая dry-run и override.
- При разовом запуске GeoRoute записывает срабатывания с override в журнал `slog` и учитывает их в счётчике процесса. Prometheus может собирать метрики по HTTP только в режиме демона.
- Семейство принимает значение `ipv4` или `ipv6`.
- Политика принимает значение `aggregate`, `201`, `202` или `203`.
- Успешные проверки не создают ряд `none`.

## Поля журнала

`--log-format=json` записывает по одному объекту JSON в строке. `--log-level` задаёт минимальный уровень. В обоих форматах записи цикла содержат `country` и три поля корреляции.
`run_id` обозначает цикл. Идентификаторы W3C `trace_id` и `span_id` обозначают трассировку и её участок.
Они содержат соответственно 32 и 16 шестнадцатеричных цифр в нижнем регистре. Значения из одних нулей недопустимы.
Логгер берёт недостающие поля из контекста и записывает каждый идентификатор один раз на верхнем уровне, даже внутри групп `slog`.
Атрибуты записи имеют приоритет над атрибутами дочернего логгера, а те — над значениями контекста.

GeoRoute заменяет секреты на `[REDACTED]` в обоих форматах, включая вложенные группы.
Без учёта регистра он скрывает токены, пароли, секреты, учётные данные, заголовки авторизации, cookie, HMAC и закрытые ключи.
Примеры полей — `client_secret`, `x-api-key`, `signing_key` и `manifest_key`.
GeoRoute сохраняет `*_file`, `*_path`, `cache_key` и `public_key`, если значения не содержат секретов.
В сообщениях, строках и ошибках он скрывает данные Bearer и Basic, закрытые ключи PEM и учётные данные URL.
Он скрывает значения параметров запроса `token`, `api_key`, `apikey`, `key`, `access_token`, `secret`, `password` и `auth`.

На уровне `info` GeoRoute записывает одно событие `circuit breaker decision` для каждого активного ключа:

| Поле | Значение |
|---|---|
| `run_id`, `country`, `target`, `instance`, `family`, `policy` | Определяют цикл и ключ |
| `state_file` | Путь к файлу baseline |
| `reason` | Причина срабатывания или `none` |
| `allowed` | `false`, если GeoRoute блокирует всю цель |
| `overridden` | `true`, если override разрешил публикацию |
| `cold_start` | `true`, если baseline отсутствует |
| `drop_ratio`, `churn_ratio` | Точные дроби или `null`, если ошибка целостности препятствует сравнению |

- При `allowed=false` GeoRoute блокирует всю цель. Проверьте `reason` перед повторным запуском.
- При `overridden=true` GeoRoute сохраняет исходную причину. Проверьте результат цикла, чтобы подтвердить публикацию.
- При ошибке сохранения baseline цель остаётся обновлённой. GeoRoute сообщает об ошибке цикла и не меняет `last-success`.

## Примеры

Прочитайте состояние обеих проб. Демон слушает `127.0.0.1:9090`:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9090/live
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9090/ready
```

Ожидаемый вывод после успешного цикла:

```text
200
200
```

Прочитайте метрики GeoRoute:

```bash
curl -fsS http://127.0.0.1:9090/metrics | grep -E '^(# (HELP|TYPE) )?georoute_(runs_total|last_success_unixtime|prefixes)'
```

Пример вывода. Значения условные:

```text
# HELP georoute_last_success_unixtime Unix timestamp of the last successful run.
# TYPE georoute_last_success_unixtime gauge
georoute_last_success_unixtime{country="ru"} 1.7983728e+09
# HELP georoute_prefixes Number of prefixes in the last aggregated set by family and source.
# TYPE georoute_prefixes gauge
georoute_prefixes{country="ru",family="v4",source="merged"} 8626
# HELP georoute_runs_total Number of full georoute runs by result.
# TYPE georoute_runs_total counter
georoute_runs_total{country="ru",result="success"} 1
```

Запросите OpenMetrics 1.0. Найдите запись журнала и спан OTLP по `trace_id` и `span_id` из exemplar.

```bash
curl -H 'Accept: application/openmetrics-text; version=1.0.0' http://192.0.2.1:9090/metrics
```

Ожидаемый фрагмент ответа при сбое цикла, включая последнюю строку.

```text
georoute_run_duration_seconds_bucket{country="ru",result="error",le="0.5"} 1 # {trace_id="0123456789abcdef0123456789abcdef",span_id="0123456789abcdef"} 0.42 1798372800.0
georoute_runs_total{country="ru",result="error"} 1.0 # {trace_id="0123456789abcdef0123456789abcdef",span_id="0123456789abcdef"} 1.0 1798372800.0
# EOF
```

Пример решения circuit breaker о блокировке при `--log-format=json`:

```json
{"time":"2026-12-27T12:00:00Z","level":"INFO","msg":"circuit breaker decision","run_id":"00000000-0000-4000-8000-000000000001","trace_id":"0123456789abcdef0123456789abcdef","span_id":"0123456789abcdef","country":"ru","target":"frr","instance":"default","family":"ipv4","policy":"aggregate","state_file":"/var/lib/georoute/circuit-breaker/breaker-<HEX>.json","reason":"drop_ratio_exceeded","allowed":false,"overridden":false,"cold_start":false,"drop_ratio":"1/4","churn_ratio":"1/4"}
```

Найдите срабатывания circuit breaker за последний час. Выполните запрос в Prometheus:

```promql
sum by (country, target, family, policy, reason) (increase(georoute_circuit_breaker_trips_total[1h]))
```

Соберите метрики с адреса loopback сервером Prometheus на том же узле:

```yaml
scrape_configs:
  - job_name: georoute
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

## Связанные документы

- [Контракт circuit breaker](circuit-breaker.md): причины и порядок восстановления.
- [Справочник конфигурации](configuration.md): флаги HTTP и журнала.
- [Эксплуатационный runbook](runbooks/operations.md): диагностика неудачного цикла.
