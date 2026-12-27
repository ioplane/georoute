---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
---

# Наблюдаемость circuit breaker

## Счётчик срабатываний

Демон публикует `georoute_circuit_breaker_trips_total{country,target,family,policy,reason}` на `/metrics`.
Каждый сработавший ключ увеличивает счётчик один раз за цикл, включая dry-run и override.
При разовом запуске GeoRoute записывает срабатывания с override в структурированный журнал `slog` и учитывает их в счётчике процесса, а сбор метрик Prometheus по HTTP доступен только в режиме демона.
Код страны записывается строчными буквами. Семейство принимает значение `ipv4` или `ipv6`.
Политика принимает значение `aggregate`, `201`, `202` или `203`. Успешные проверки не создают ряд `none`.

Чтобы найти срабатывания за последний час, выполните запрос в Prometheus.

```promql
sum by (country, target, family, policy, reason) (increase(georoute_circuit_breaker_trips_total[1h]))
```

## Лог решений

На уровне `info` GeoRoute записывает одно решение для каждого активного ключа.
Определите цикл и ключ по полям `run_id`, `country`, `target`, `instance`, `family` и `policy`.
Поле `state_file` указывает файл baseline. Поле `cold_start` указывает на отсутствие baseline.
Поля `drop_ratio` и `churn_ratio` содержат точные дроби или `null`, если ошибка целостности препятствует сравнению.

- При `allowed=false` GeoRoute блокирует всю цель. Проверьте `reason` перед повторным запуском.
- При `overridden=true` GeoRoute сохраняет исходную причину. Проверьте результат цикла для подтверждения публикации.
- При ошибке сохранения baseline цель остаётся обновлённой. GeoRoute сообщает об ошибке цикла и сохраняет прежнее значение `last-success`.

См. [причины срабатывания и порядок восстановления](circuit-breaker.md) и [настройки HTTP](configuration.md).
