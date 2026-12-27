---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "reference"
template: "templates/reference.md"
---

# Справочник наблюдаемости

Справочник предназначен для операторов, которые следят за работой `georoute`. Он перечисляет пробы HTTP, метрики Prometheus и поля структурированного журнала. Используйте его, чтобы настроить оповещения и найти причину сбоя цикла или срабатывания circuit breaker.

## Поток сигналов

HTTP доступен только в режиме демона. Для него нужны `--http-addr` и положительный `--refresh-interval`. Журнал записывается в stderr во всех режимах.

```mermaid
sequenceDiagram
    participant C as Цикл обновления
    participant M as Маркер last-success
    participant H as Сервер HTTP
    participant P as Prometheus или проба
    participant L as slog в stderr
    C->>L: Записать события с run_id и country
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
    H-->>P: Метрики в формате Prometheus
```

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

### Счётчик срабатываний circuit breaker

Демон публикует `georoute_circuit_breaker_trips_total{country,target,family,policy,reason}` на `/metrics`.

- Каждый сработавший ключ увеличивает счётчик один раз за цикл, включая dry-run и override.
- При разовом запуске GeoRoute записывает срабатывания с override в журнал `slog` и учитывает их в счётчике процесса. Prometheus может собирать метрики по HTTP только в режиме демона.
- Семейство принимает значение `ipv4` или `ipv6`.
- Политика принимает значение `aggregate`, `201`, `202` или `203`.
- Успешные проверки не создают ряд `none`.

## Поля журнала

`--log-format=json` записывает по одному объекту JSON в строке. `--log-level` задаёт минимальный уровень. Каждая запись цикла содержит `run_id` и `country`.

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

Пример решения circuit breaker о блокировке при `--log-format=json`:

```json
{"time":"2026-12-27T12:00:00Z","level":"INFO","msg":"circuit breaker decision","run_id":"00000000-0000-4000-8000-000000000001","country":"ru","target":"frr","instance":"default","family":"ipv4","policy":"aggregate","state_file":"/var/lib/georoute/circuit-breaker/breaker-<HEX>.json","reason":"drop_ratio_exceeded","allowed":false,"overridden":false,"cold_start":false,"drop_ratio":"1/4","churn_ratio":"1/4"}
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
