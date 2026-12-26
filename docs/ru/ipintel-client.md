---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Клиент IP intelligence (TLS 1.3)

Документ описывает протокольный контракт `--source=ipintel`, требования к файлам секретов, ограничения пагинации и математическую проверку вычитания блок-листов в пакете `internal/ipintel` и `ipintel_source.go`.

## Флаги CLI и переменные окружения

| Флаг | Переменная окружения | Обязательность | Назначение |
|---|---|---|---|
| `--source` | `GEOROUTE_SOURCE` | Нет | Значение `ipintel` (по умолчанию `ripe`). |
| `--ipintel-url` | `GEOROUTE_IPINTEL_URL` | При `ipintel` | Базовый HTTPS origin без пути, query, фрагмента и логина. |
| `--ipintel-token-file` | `GEOROUTE_IPINTEL_TOKEN_FILE` | При `ipintel` | Обычный файл с правами `0600` и bearer-токеном (до 8192 байт). |
| `--ipintel-ca-file` | `GEOROUTE_IPINTEL_CA_FILE` | Нет | Обычный PEM-файл корневых сертификатов (до 1 МиБ). |
| `--ipintel-blocklists` | `GEOROUTE_IPINTEL_BLOCKLISTS` | Нет | Имена блок-листов через запятую для вычитания из покрытия страны. |

Передача любого флага `--ipintel-*` при `--source=ripe` завершает запуск ошибкой конфигурации.

## Цикл обновления и жизненный цикл токена

Каждый цикл выполняет шесть детерминированных шагов:

1. **Перечитывание токена и сертификатов:** файлы `--ipintel-token-file` и `--ipintel-ca-file` открываются с `O_NOFOLLOW | O_NONBLOCK` на каждом тике демона, подхватывая ротацию ключей без перезапуска. Вызов `defer tok.Zero()` очищает буфер токена по завершении цикла.
2. **Загрузка снимка страны:** выполняется `GET /v1/prefixes?country=<CC>&limit=1000` по TLS 1.3 (`MinVersion: tls.VersionTLS13`, без редиректов). Пустой снимок, маршрут `/0`, неканонические биты хоста и адреса IPv4-mapped IPv6 отклоняются fail-closed.
3. **Загрузка блок-листов:** для каждого списка выполняется `GET /v1/blocklists?list=<name>&limit=1000`. Пустой блок-лист считается ошибкой, чтобы сбой источника не отключил фильтрацию.
4. **Объединение с extras и `bgp.tools`:** добавляются префиксы из `--extras-v4-file`, `--extras-v6-file` и опциональной выборки `bgp.tools` с проверкой отсутствия `/0`.
5. **Верифицированное вычитание:** отдельно для IPv4 и IPv6 вычисляется разность `Aggregate(source) \ Aggregate(blocklists)`, проверяется минимальность покрытия `VerifyMinimalCover` и точное совпадение принадлежности во всех граничных точках `{first(p), last(p), first(p)-1, last(p)+1}`.
6. **Применение к цели:** при непустом результате покрытие передаётся в адаптер `frr`, `gobgp-feed`, `iosxe` или `file`.

## Формат страниц и лимиты ресурсов

Объекты префиксов содержат поля `prefix`, `country`, `source` (`operator_override`, `ip2location_proxy`, `rfc8805_geofeed`, `bgp_rpki_irr`, `rir_delegated`, `ripestat`, `ipinfo`, `iplocate`, `dbip_lite` или `ip2location_lite`) и `policy` (`201`, `202`, `203`, `block` или `ignore`). Опциональный эндпоинт `GET /v1/asns` передаёт метаданные ASN при работе `ipintel` в составе `--source=multi`. Элементы блок-листов передаются строками CIDR. Каждая страница обязана содержать массив `items` и непустой `nextCursor` либо явный `nextCursor: null`.

| Ограничение | Значение | Ошибка |
|---|---:|---|
| `Limit` | `1000` записей на страницу | HTTP-ошибка сервера |
| `MaxPages` | `1000` страниц на снимок | `ipintel.ErrMaxPagesExceeded` |
| `MaxBodyBytes` | `4194304` байта (4 МиБ) | `ipintel.ErrBodyTooLarge` |
| Уникальность курсора | 1 обращение на курсор | `ipintel.ErrCursorCycle` |

Ошибки RFC 9457 (`application/problem+json`) разбираются в `*ipintel.ProblemError` с маскированием токена строкой `[REDACTED]`. Метод `Error()` выводит только код HTTP и стандартную фразу статуса, исключая попадание текста внешнего сервера в логи.
