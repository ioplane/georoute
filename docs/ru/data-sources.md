---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Мульти-источники, приоритеты и внешние провайдеры

Документ описывает автономный режим объединения источников (`--source=multi` или `--sources=...`), 128-битную интервальную алгебру приоритетов, классификацию провайдеров по политикам маршрутизации, работу с API-ключами и лицензионные требования источников.

## Интервальная модель приоритетов (Sweep-Line)

Одиночный источник префиксов подвержен задержкам обновления реестров, трансграничным субарендам LIR и отсутствию разметки VPN или хостинг-сетей. В мульти-источниковом режиме пакет `internal/provenance` переводит каждое IPv4 и IPv6 наблюдение в точный 128-битный целочисленный интервал (`[start, end]`, без чисел с плавающей точкой) и разрешает пересечения за один проход сканирующей прямой с min-heap:

1. **Ранг авторитетности (`Source.Rank()`):** в каждой точке адресного пространства побеждает источник с меньшим числовым рангом.
2. **Наибольшая длина префикса (`SourceBits`):** при равном ранге побеждает наблюдение с более узкой исходной маской.
3. **Приоритет жёстких исключений (`PolicyBlock`):** блокировки прокси-баз, флаги анонимности/VPN и совпадения с `--exclude-provider-types` получают ранг `15` (`ip2location_proxy`), вырезая VPN-сети даже внутри страновых блоков RIR или BGP, но сохраняя приоритет ручных списков оператора (ранг `10`).
4. **Граничный оракул:** в обоих режимах DFZ функция `verifySweepOracle` делит адресное пространство
   по границам входных интервалов, допустимых анонсов DFZ и выходных префиксов.
   Турнирное дерево независимо выбирает победителя для каждого участка.
   Если проверка DFZ обязательна, допустимый анонс должен покрывать весь участок.
   Оракул сверяет общее покрытие и политики `201`, `202`, `203` и `block`.
   Если побеждает `block`, участок исключается из всех выходных покрытий.

```mermaid
flowchart LR
    RIR["5 реестров RIR + RIPE Stat"] --> Sweep["128-битный Sweep-Line (Min-Heap)"]
    Geo["IPinfo + IPLocate + DB-IP + IP2Location"] --> Sweep
    Overrides["RFC 8805 Geofeed + Extras оператора + Блок-листы"] --> Sweep
    BGP["MRT RIB (BGPKIT) + bgp.tools + RPKI VRP"] --> Sweep
    Sweep --> Policies["Политики: 201 (ISP) / 202 (Cloud) / 203 (CDN) / block (VPN)"]
    Policies --> Targets["FRR + nftables | Подписанный фид GoBGP | Cisco IOS XE | Файл CIDR"]
```

## Таблица рангов источников

| Ранг | Идентификатор | Провайдер / флаг CLI | Авторизация | Роль при разрешении интервалов |
|---:|---|---|---|---|
| `0` | Статическое исключение | `--blocklist-sources`, `--exclude-special-use`, RPKI `AS0` | Нет | Безусловное вычитание (спецдиапазоны RFC 6890, блок-листы, RFC 7607 AS0). |
| `10` | `operator_override` | `--extras-v4-file`, `--extras-v6-file` | Нет | Высший маршрутизируемый приоритет оператора поверх прокси-блоков и geofeed. |
| `15` | `ip2location_proxy` | `--ip2proxy-db`, `--exclude-provider-types`, флаги VPN | Токен (Lite) | Вычитание VPN, Tor, открытых прокси и исключённых классов провайдеров. |
| `20` | `rfc8805_geofeed` | `geofeed` (`--geofeed-sources`) | Нет | Операторские CSV-файлы RFC 8805 (перенос подсетей в другую страну или подавление). |
| `30` | `bgp_rpki_irr` | `mrt`, `bgptools`, `--rpki-vrp-source` | Нет | Реальные BGP-анонсы DFZ с проверкой origin ASN по RFC 6811 RPKI VRP. |
| `40` | `rir_delegated` | `rir` (`ripencc,arin,apnic,lacnic,afrinic`) | Нет | Реестры выделенных IPv4, IPv6 и национальных ASN пяти мировых RIR. |
| `45` | `ripestat` | `ripe` | Нет | Снимок RIPE Stat `country-resource-list` по HTTPS. |
| `50` | `ipinfo` | `ipinfo` (`--ipinfo-token-file`) | Токен | Базы IPinfo Lite/Core/Plus (CSV и JSONL) и REST API `/AS{asn}` + `/batch`. |
| `60` | `iplocate` | `iplocate` (`--iplocate-token-file` опционально) | Ключ (опц.) | Коммерческие выгрузки IPLocate либо открытые ежедневные архивы CC BY 4.0. |
| `70` | `dbip_lite` | `dbip` | Нет | Ежемесячные базы DB-IP Lite Country/City + ASN с откатом на прошлый месяц по `HEAD`. |
| `80` | `ip2location_lite` | `ip2location` (`--ip2location-token-file`) | Токен | База 128-битных десятичных диапазонов IP2Location `DB1LITEIPV6`. |

Для `ipintel` GeoRoute проверяет [удалённые источники, политики и ASN](ipintel-client.md) до объединения.
Удалённые записи `ignore` не участвуют в разрешении пересечений.

В записях RIR для IPv4 число адресов должно быть положительным, а диапазон не должен выходить за пределы IPv4.
GeoRoute проверяет число адресов до вычисления последнего адреса.
GeoRoute отклоняет выгрузку, если покрытие CIDR пусто или содержит маршрут по умолчанию.

## Классификация провайдеров и политики маршрутизации

`georoute` классифицирует автономные системы по имени организации, домену, флагам приватности/типа IPinfo и опциональному каталогу `--asn-catalog` (JSON или CSV):

| Класс провайдера | Политика | Типовое применение в BGP / PBR |
|---|---|---|
| `isp`, `mobile`, `enterprise`, `education`, `unknown` | `201` | Основные абонентские, мобильные и корпоративные сети страны. |
| `hosting`, `cloud` | `202` | Дата-центры и облачные платформы (отдельное community или фильтрация). |
| `cdn` | `203` | Сети доставки контента и anycast-узлы. |
| `vpn` (включая прокси, Tor, relay, anonymous) | `block` | Fail-closed исключение при `--policy-by-provider` или `--exclude-provider-types=vpn`. |

Флаг `--gobgp-policy-filter=201` (или `201,203`) ограничивает выдачу в целевой адаптер выбранными политиками.

## Настройка источников с API-ключами

Токены читаются только из обычных файлов с правами `0600`, открываемых с `O_NOFOLLOW`. Секреты не передаются в аргументах CLI, не попадают в имена кэш-файлов, удаляются из заголовка `Authorization` при междоменных редиректах на CDN, редактируются в текстах ошибок и зануляются в памяти (`tok.Zero()`) в конце каждого цикла.

### IPinfo (выгрузки баз данных и REST API `/AS{asn}` + `/batch`)

Пакет `internal/providers` поддерживает как потоковую загрузку баз IPinfo (`ipinfo_lite.csv.gz`, `ipinfo_lite.json.gz`, `ipinfo_asn.csv.gz`, `ipinfo_asn.json.gz`, Core и Plus), так и протокол REST API официального Go SDK IPinfo (`GET /AS{asn}/json` и `POST /batch?filter=1` пачками до 1000 ASN с `Authorization: Bearer` и проверкой `rpki_status`):

```bash
install -m 0600 /dev/null /etc/georoute/ipinfo.token
# Запишите токен IPinfo в /etc/georoute/ipinfo.token

# Для проверочного запуска нужны свежие записи кэша RIR, IPinfo, IPLocate и DB-IP.
georoute \
  --country=UZ \
  --source=multi \
  --sources=rir,ipinfo,iplocate,dbip \
  --ipinfo-token-file=/etc/georoute/ipinfo.token \
  --iplocate-token-file=/etc/georoute/iplocate.token \
  --exclude-provider-types=vpn \
  --policy-by-provider \
  --exclude-special-use \
  --dry-run

# Прямой пакетный опрос ASN через REST API без скачивания полной базы:
georoute \
  --country=UZ \
  --sources=ipinfo \
  --ipinfo-token-file=/etc/georoute/ipinfo.token \
  --ipinfo-asns=AS64496,AS64497 \
  --dry-run
```

В ответе на запрос одного ASN поле `asn` обязательно и должно точно совпадать с запросом, например `AS64496`.
В каждом пакетном ответе набор ключей должен точно совпадать с запросом.
Если поле `asn` отсутствует, ASN задаёт ключ записи. Если поле есть, его значение должно точно совпадать с ключом.
GeoRoute проверяет весь пакет до обновления снимка.

В CSV IPinfo пустое поле, `false` и `0` выключают флаг, а `true` и `1` включают его.
GeoRoute игнорирует пробелы по краям поля и регистр букв.
GeoRoute проверяет все 8 флагов и отклоняет выгрузку при любом другом значении.

### IPLocate и IP2Location / IP2Proxy

- **IPLocate (`--iplocate-token-file`):** загружает ежедневные архивы `ip-to-country.csv.zip` и `ip-to-asn.csv.zip` с `https://www.iplocate.io/download/`. При `--iplocate-allow-open-fallback=true` (по умолчанию), если ключ предназначен только для точечного lookup API или не задан, выполняется автоматический переход на открытые ежедневные базы IPLocate (CC BY 4.0).
- **IP2Location / IP2Proxy (`--ip2location-token-file`):** скачивает `DB1LITEIPV6` (`--ip2location-db=DB1LITEIPV6`) и опциональную базу прокси `PX2LITEIPV6` (`--ip2proxy-db=PX2LITEIPV6`) с `https://www.ip2location.com/download`, преобразуя 128-битные десятичные диапазоны в минимальное покрытие CIDR.

### Дампы BGP RIB (MRT + BGPKIT Broker) и RPKI VRP

При `--require-dfz-announced` адрес должен входить и в покрытие победившей политики целевой страны, и в допустимое покрытие DFZ.
Для каждого анонса MRT и bgp.tools сохраняют пару из префикса и ASN источника маршрута, включая ASN за пределами целевой страны.

- Пустая запись RIB или путь без конечного сегмента `AS_SEQUENCE` не подтверждают анонс. Обработчик MRT пропускает пути с AS0 или зарезервированным последним ASN диапазона (RFC 7300). При повреждённом атрибуте MRT или некорректном ASN в bgp.tools загрузка останавливается.
- При `--rpki-vrp-source` GeoRoute сверяет каждую пару с VRP до агрегации. Проверка допускает `Valid` и `NotFound` и отклоняет `Invalid`.
- Достаточно одного допустимого ASN источника. Если все источники недопустимы, анонс не подтверждает географическое наблюдение, даже если у наблюдения нет ASN.

Для `--dry-run` используйте локальный дамп MRT и свежие записи кэша RIR и IPinfo.
Для поиска дампов через брокер замените `--mrt-sources` на `--bgpkit-collectors=route-views2,rrc00` и уберите `--dry-run`.

```bash
georoute \
  --country=UZ \
  --sources=rir,ipinfo,mrt \
  --ipinfo-token-file=/etc/georoute/ipinfo.token \
  --mrt-sources=/var/lib/georoute/rib.mrt.gz \
  --rpki-vrp-source=/var/lib/routinator/vrps.json \
  --require-dfz-announced \
  --exclude-special-use \
  --dry-run
```

GeoRoute обрабатывает выбранные источники в четыре этапа независимо от их порядка в `--sources`.

1. Загружает `--asn-catalog`, дополнительные префиксы оператора, списки блокировки и RPKI VRP. Затем читает независимые источники по порядку — `dbip`, `geofeed`, базы `ip2location` и `ipinfo`, `iplocate`, `ripe` и `rir`.
2. Если выбран `ipinfo`, запрашивает через API IPinfo данные по ASN из `--ipinfo-asns`. При `--ipinfo-batch-asns` добавляет все ASN первого этапа, включая ASN с другой страной или без страны. Каждый ASN запрашивает один раз.
3. Запускает `bgptools` и `mrt` с обогащённым каталогом. Автоматический отбор включает ASN, если хотя бы одна из записанных стран совпадает с `--country`.
4. Последним опрашивает `ipintel`. При `--exclude-provider-types` или `--policy-by-provider` сверяет весь каталог `/v1/asns` с локальными данными, включая ASN без удалённого префикса.

При любом из двух флагов конфликт известных классов провайдера прерывает цикл. Локальные конфликты останавливают обработку до отбора маршрутов BGP, удалённые — до публикации.

## Лицензионные уведомления источников данных

При распространении сгенерированных фидов или производных артефактов сохраняйте атрибуцию подключённых открытых баз:

- **RIR Extended Delegated, RIPE RIS и RIPE Stat:** данные реестров RIPE NCC, ARIN, APNIC, LACNIC и AFRINIC.
- **University of Oregon RouteViews:** архивы MRT RIB распространяются по лицензии CC BY 4.0 (`routeviews.org`), поиск дампов — через BGPKIT Broker.
- **IPinfo Lite:** данные IP-адресации предоставлены [IPinfo](https://ipinfo.io) по лицензии CC BY-SA 4.0 (либо коммерческой лицензии для Core/Plus).
- **Открытые базы IPLocate:** данные геолокации и ASN предоставлены [IPLocate.io](https://www.iplocate.io) по лицензии CC BY 4.0.
- **DB-IP Lite:** данные геолокации предоставлены [DB-IP](https://db-ip.com) по лицензии CC BY 4.0.
- **IP2Location / IP2Proxy LITE:** включает данные IP2Location LITE с `https://lite.ip2location.com` (CC BY-SA 4.0).
