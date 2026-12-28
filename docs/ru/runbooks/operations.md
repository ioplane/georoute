---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "runbook"
template: "../templates/runbook.md"
---

# Runbook: диагностика и восстановление узла `georoute` (выходной узел Linux)

Runbook предназначен для дежурных операторов выходных узлов Linux, где `georoute` работает с FRR и `nftables`. Он помогает найти сбой и восстановить один экземпляр страны. В итоге экземпляр публикует проверенное покрытие префиксов или узел выведен из BGP.

В примерах используется экземпляр `georoute@ru`. Полное выполнение этого runbook не зафиксировано. Раздел 8 перечисляет известные виды сбоев, а не ловушки из практики.

| Свойство | Значение |
|---|---|
| Узел | `<HOST>` |
| Экземпляр | `georoute@ru` |
| Проверенный путь | Не зафиксирован |
| Длительность | Не измерялась |
| Последнее выполнение | Не выполнялся |

```mermaid
flowchart TD
    Start["Раздел 1: выполнить предварительные проверки"] --> Symptom{"Какой симптом?"}
    Symptom -->|"Соседи не получают префиксы страны"| BGP["Раздел 2: проверить анонсы BGP"]
    Symptom -->|"Трафик обходит локальный аплинк"| PBR["Раздел 3: проверить маркировку пакетов и PBR"]
    Symptom -->|"Цикл завершился с ошибкой"| Log{"Что сообщает журнал?"}
    Symptom -->|"Ошибка IOS XE или подписанного фида"| Remote["Раздел 5: проверить удалённую цель"]
    Log -->|"Откат не удался"| Hold["Раздел 4.3: остановить запись и сравнить обе плоскости"]
    Log -->|"Откат проверен"| Fix["Раздел 4.2: устранить исходную ошибку"]
    Log -->|"Решение circuit breaker"| Trip["Раздел 4.5: проверить причину срабатывания"]
    BGP --> Post{"Раздел 6: все проверки пройдены?"}
    PBR --> Post
    Hold --> Post
    Fix --> Post
    Trip --> Post
    Remote --> Post
    Post -->|"Да"| Done["Завершить работу"]
    Post -->|"Нет"| Drain["Раздел 7: выполнить откат или вывести узел"]
```

## 0. Правила без исключений

1. Если журнал содержит `rollback failed`, остановите автоматические повторы и все другие процессы записи в `/etc/frr/frr.conf`.
2. После неудачного отката не перезагружайте FRR до проверки обоих наборов `nftables`.
3. При выводе узла не очищайте `ru_v4` и `ru_v6`, пока хотя бы один сосед в любом VRF получает управляемый префикс IPv4 или IPv6.
4. Перед запуском с `--force` выполните `vtysh -C -f /etc/frr/frr.conf`.
5. Не храните `GEOROUTE_CIRCUIT_BREAKER_OVERRIDE` в `EnvironmentFile`. Этот параметр нужен для одного разового запуска.
6. Не помещайте токены, закрытые ключи и ключи манифеста в задачу или журнал.
7. Не запускайте вручную цикл для этого узла без настроек из `/etc/georoute/ru.env`. Команда без них использует источник RIPE и цель по умолчанию и не включает circuit breaker. Автономные команды из разделов 5.2 и 5.3 не меняют узел, правило на них не действует.

## 1. Предварительные проверки

1. Проверьте FRR:

   ```sh
   systemctl is-active frr
   ```

   Ожидаемый вывод:

   ```text
   active
   ```

2. Проверьте текущую конфигурацию FRR:

   ```sh
   sudo vtysh -C -f /etc/frr/frr.conf
   ```

   Ожидаемый результат: код выхода `0`.

3. Создайте резервную копию конфигурации FRR. Замените `YYYY-MM-DD` текущей датой:

   ```sh
   sudo cp -p /etc/frr/frr.conf /etc/frr/frr.conf.YYYY-MM-DD
   ```

4. Сравните копию с исходным файлом:

   ```sh
   sudo cmp /etc/frr/frr.conf /etc/frr/frr.conf.YYYY-MM-DD
   ```

   Ожидаемый результат: вывода нет, код выхода `0`.

5. Проверьте источник и число префиксов с настройками экземпляра. Эта команда не меняет узел:

   ```sh
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
     /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false --dry-run
   ```

   Ожидаемый результат: код выхода `0` и запись `dry-run summary` с числом префиксов.

Все ручные запуски в этом runbook используют эту форму команды:

- `EnvironmentFile` загружает источник, цель, фильтры, пути и настройки circuit breaker экземпляра.
- Флаги `--refresh-interval=0 --http-addr= --enable-pprof=false` задают один запуск без HTTP, даже если файл включает режим демона.
- Журнал выводится в терминал, а не в журнал `georoute@ru.service`.
- Если drop-in systemd задаёт другие переменные `GEOROUTE_*`, добавьте каждую через `--setenv=<NAME>=<VALUE>`.
- Работающий экземпляр удерживает свою блокировку. В режиме демона остановите `georoute@ru.service` перед ручным запуском без `--dry-run`. После него снова запустите службу.

## 2. Процедура — диагностика отсутствующих анонсов BGP

### 2.1 Проверка экземпляра и последнего цикла

1. Проверьте таймер и службу:

   ```sh
   systemctl status georoute@ru.timer georoute@ru.service
   ```

2. Прочитайте последние записи журнала:

   ```sh
   journalctl -u georoute@ru.service --no-pager -n 50
   ```

   Ожидаемый результат: последний цикл записал `frr.conf updated` или `frr.conf unchanged` и завершился с кодом `0`. Если цикл завершился с ошибкой, перейдите к разделу 4.

### 2.2 Проверка блока маркеров

Убедитесь, что блок маркеров в `/etc/frr/frr.conf` содержит префиксы:

```sh
sed -n '/BEGIN-RU-FEED-V4/,/END-RU-FEED-V4/p' /etc/frr/frr.conf | head -n 10
```

Ожидаемый результат: между маркерами есть строки `network <cidr> route-map MARK-RU-EXIT`.

### 2.3 Проверка локальной таблицы BGP

1. Проверьте, что действует `no bgp network import-check`:

   ```sh
   sudo vtysh -c 'show running-config' | grep -E 'import-check|MARK-RU-EXIT' | head -n 10
   ```

2. Проверьте, что BGP содержит маршруты:

   ```sh
   sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT' | head -n 20
   ```

   Ожидаемый результат: префиксы есть в локальной таблице маршрутной информации (RIB) BGP. Если их нет, добавьте `no bgp network import-check` в `router bgp <ASN>`.

### 2.4 Проверка исходящей политики соседа

Прочитайте маршруты, которые FRR анонсирует соседу:

```sh
sudo vtysh -c 'show bgp ipv4 unicast neighbors 203.0.113.1 advertised-routes' | head -n 20
```

Ожидаемый результат: FRR анонсирует префиксы страны. Если список пуст, проверьте, что исходящая `route-map` соседа разрешает `CL-RU-EXIT`.

## 3. Процедура — диагностика маркировки пакетов nftables и PBR

Используйте эту процедуру, если трафик обходит локальный страновой аплинк. Маршрутизация на основе политик (PBR) выбирает таблицу маршрутизации по метке пакета.

### 3.1 Проверка адреса в наборе интервалов

```sh
sudo nft get element inet pbr ru_v4 '{ 198.51.100.10 }'
```

Ожидаемый результат: `nft` выводит найденный интервал без ошибки.

### 3.2 Проверка выбора маршрута ядром

```sh
ip -4 route get 198.51.100.10 mark 0x201
```

Ожидаемый результат: вывод содержит `table 100` и шлюз локального аплинка. Иначе восстановите правило:

```sh
sudo ip -4 rule add fwmark 0x201 lookup 100 priority 100
```

Повторите проверку маршрута. Продолжайте, только если вывод содержит `table 100`.

### 3.3 Трассировка рабочих пакетов

1. Добавьте временное правило со счётчиком:

   ```sh
   sudo nft 'add rule inet pbr prerouting ip daddr 198.51.100.10 counter comment "georoute-trace"'
   ```

2. Прочитайте счётчик и номер правила:

   ```sh
   sudo nft -a list chain inet pbr prerouting | grep georoute-trace
   ```

   Ожидаемый результат: одно правило со счётчиком пакетов и значением `handle`. Счётчик растёт, пока поступает подходящий трафик.

3. Удалите временное правило по номеру:

   ```sh
   sudo nft delete rule inet pbr prerouting handle <HANDLE>
   ```

4. Проверьте, что правило и его номер удалены:

   ```sh
   sudo nft -a list chain inet pbr prerouting
   ```

   Ожидаемый результат: код выхода `0`. Вывод содержит цепочку без правила `georoute-trace`. Если правило осталось, повторите шаг 3 с его номером.

## 4. Процедура — восстановление после срабатывания circuit breaker или неудачного отката

### 4.1 Чтение последнего цикла и его режима

1. Прочитайте последний цикл:

   ```sh
   journalctl -u georoute@ru.service
   ```

2. Перед повторным запуском проверьте режим:

   - При `--nft=true` включите `--reload=true` и выберите `--frr-reload-mode=reload` или `incremental`.
   - GeoRoute отклоняет `--reload=false` или `--frr-reload-mode=none`, если не указано `--nft=false`.
   - Эти два режима записывают только `frr.conf` и требуют доступа на чтение к работающему FRR. Обе рабочие плоскости не меняются.

3. Найдите текст журнала в таблице:

| Текст журнала или событие | Состояние узла | Следующий раздел |
|---|---|---|
| Ошибка маркеров, снимка, `vtysh -C` или `nft -c -f -` | `frr.conf` и обе рабочие плоскости не изменены | 4.2 |
| `apply failed and rollback verified` | Файл, рабочие сети и включённые наборы совпадают со своими снимками | 4.2 |
| `rollback failed` | Состояние не подтверждено | 4.3 |
| `circuit breaker decision` с `allowed=false` | GeoRoute не начал запись в цель | 4.5 |

### 4.2 Устранение ошибки при неизменном или восстановленном состоянии

Цикл завершился с ошибкой, но прежнее состояние действует.

1. При ошибке до применения проверьте обе пары маркеров, маршрутизатор, VRF и семейства адресов.
2. Убедитесь, что `frr.conf` — обычный файл размером до 8 МиБ.
3. При ошибке `nftables` проверьте оба набора командами из раздела 4.4. GeoRoute передаёт в `nft -f -` именно тот пакет команд, который прошёл проверку.
4. Устраните исходную ошибку до повторного запуска.
5. Опубликуйте следующий согласованный фид через юнит. В режиме демона используйте `restart` вместо `start`:

   ```sh
   sudo systemctl start georoute@ru.service
   ```

6. Прочитайте результат:

   ```sh
   systemctl show georoute@ru.service --property=Result
   ```

   Ожидаемый вывод:

   ```text
   Result=success
   ```

7. Используйте раздел 4.7, только если FRR должен повторно применить неизменный `frr.conf`.

### 4.3 Действия после неудачного отката

Процесс завершается с кодом `1` и не меняет `last-success`. Отдельный лимит отката в 10 секунд включает итоговые проверки под блокировкой `.georoute-frr.lock`. После истечения лимита состояние не подтверждено.

1. Остановите таймер и службу экземпляра:

   ```sh
   sudo systemctl stop georoute@ru.timer georoute@ru.service
   ```

2. Проверьте, что оба юнита неактивны:

   ```sh
   systemctl is-active georoute@ru.timer georoute@ru.service
   ```

   Ожидаемый результат: ни одна строка не содержит `active` или `activating`.

3. Остановите все другие процессы записи в общий `/etc/frr/frr.conf`, включая экземпляры других стран.
4. Не перезагружайте FRR. Перейдите к разделу 4.4.

GeoRoute восстанавливает и проверяет оба набора `nftables` до восстановления рабочих маршрутов. Он пропускает перезагрузку FRR и инкрементальные команды в двух случаях:

- Восстановление или проверка набора завершились с ошибкой.
- Восстановленные наборы PBR не полностью покрывают каждый префикс, который FRR анонсировал бы повторно.

Файл уже может содержать прежнюю конфигурацию, пока в FRR остаётся частичное обновление.

### 4.4 Сравнение и восстановление обеих плоскостей

1. Сравните каждый компонент с последним исправным состоянием. Проверьте IPv4 и IPv6 по отдельности, включая отозванные префиксы:

   ```sh
   sudo vtysh -C -f /etc/frr/frr.conf
   sudo vtysh -c 'show running-config'
   sudo nft -j list set inet pbr ru_v4
   sudo nft -j list set inet pbr ru_v6
   ```

2. Проверьте route-map страны в нужном VRF.
3. Если все компоненты совпадают с последним исправным состоянием, перейдите к шагу 14.
4. Выберите согласованный файл FRR. Используйте копию из раздела 1 или другую проверенную копию. Замените `<APPROVED_FRR_CONF>` её путём.
5. Создайте один пакет `nftables` для обоих наборов из блоков маркеров согласованного файла:

   ```sh
   sudo awk '
     BEGIN { print "flush set inet pbr ru_v4"; print "flush set inet pbr ru_v6" }
     /BEGIN-RU-FEED-V4/ { name = "ru_v4" }
     /BEGIN-RU-FEED-V6/ { name = "ru_v6" }
     /END-RU-FEED-V/ { name = "" }
     name != "" && $1 == "network" { print "add element inet pbr " name " { " $2 " }" }
   ' <APPROVED_FRR_CONF> | sudo tee /var/lib/georoute/ru-pbr.nft > /dev/null
   ```

6. Подсчитайте управляемые префиксы в согласованном файле:

   ```sh
   sudo grep -c '^ *network .* route-map MARK-RU-EXIT$' <APPROVED_FRR_CONF>
   ```

7. Подсчитайте префиксы в пакете:

   ```sh
   sudo grep -c '^add element inet pbr ' /var/lib/georoute/ru-pbr.nft
   ```

   Продолжайте, только если оба числа равны и больше `0`. Неполный пакет удаляет из наборов нужные префиксы.

8. Проверьте пакет без изменений:

   ```sh
   sudo nft -c -f /var/lib/georoute/ru-pbr.nft
   ```

   Ожидаемый результат: код выхода `0`.

9. Восстановите оба набора одной транзакцией:

   ```sh
   sudo nft -f /var/lib/georoute/ru-pbr.nft
   ```

10. Прочитайте оба набора:

    ```sh
    sudo nft list set inet pbr ru_v4
    sudo nft list set inet pbr ru_v6
    ```

    Ожидаемый результат: каждый набор содержит все префиксы своего семейства адресов из пакета. Если префикса нет, не перезагружайте FRR.

11. Если `/etc/frr/frr.conf` отличается от согласованного файла, восстановите его. Затем сравните оба файла:

    ```sh
    sudo cp -p <APPROVED_FRR_CONF> /etc/frr/frr.conf
    sudo cmp <APPROVED_FRR_CONF> /etc/frr/frr.conf
    ```

    Ожидаемый результат: `cmp` ничего не выводит, код выхода `0`.

12. Проверьте файл:

    ```sh
    sudo /usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
    ```

    Ожидаемый результат: код выхода `0`.

13. Перезагрузите FRR, чтобы повторно анонсировать маршруты. Затем повторите шаг 1:

    ```sh
    sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
    ```

    Ожидаемый результат: рабочие сети совпадают с файлом. Оба набора покрывают их полностью.

14. Возобновите расписание только после успешных проверок. В режиме демона вместо таймера запустите `georoute@ru.service`:

    ```sh
    sudo systemctl start georoute@ru.timer
    ```

15. Проверьте юнит выбранного режима работы. В режиме таймера проверьте таймер:

    ```sh
    systemctl is-active georoute@ru.timer
    ```

    В режиме демона проверьте службу. Таймер в этом режиме [остаётся отключённым](../deployment.md):

    ```sh
    systemctl is-active georoute@ru.service
    ```

    Ожидаемый вывод в любом режиме:

    ```text
    active
    ```

Флаг `--force` не восстанавливает утраченный снимок из памяти.

### 4.5 Обработка срабатывания circuit breaker

Один заблокированный ключ блокирует всю цель на этот цикл. Прежнее состояние цели продолжает действовать.

1. Найдите записи решений:

   ```sh
   sudo journalctl -u georoute@ru.service --no-pager | grep 'circuit breaker decision'
   ```

2. Прочитайте `reason`, `drop_ratio`, `churn_ratio` и `state_file` в записи с `allowed=false`.
3. Выберите действие:

   | Причина | Действие |
   |---|---|
   | `drop_ratio_exceeded`, `churn_ratio_exceeded`, `stale_baseline` | Подтвердите изменение по независимому источнику, затем выполните шаг 4 |
   | `empty_next` | Проверьте источник. Override не может опубликовать пустую цель |
   | `cold_start` | [Создайте первые baseline](../circuit-breaker.md) |
   | `corrupt_baseline`, `family_mismatch` | Перейдите к разделу 4.6. Override не обходит эти причины |

4. Один раз примите проверенное изменение с настройками экземпляра:

   ```sh
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
     /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false \
     --circuit-breaker --circuit-breaker-override
   ```

   Ожидаемый результат: код выхода `0`. Журнал содержит `overridden=true` и исходную причину.

### 4.6 Замена повреждённого baseline

1. Перенесите файл из поля `state_file` за пределы каталога состояния:

   ```sh
   sudo mv /var/lib/georoute/circuit-breaker/breaker-<HEX>.json <QUARANTINE_DIR>/breaker-<HEX>.json.corrupt
   ```

2. Проверьте, что исходного пути больше нет, а перенесённый файл существует:

   ```sh
   sudo test ! -e /var/lib/georoute/circuit-breaker/breaker-<HEX>.json
   sudo ls -l <QUARANTINE_DIR>/breaker-<HEX>.json.corrupt
   ```

   Ожидаемый результат: код выхода `0` у каждой команды. `ls` показывает перенесённый файл. Если проверка не пройдена, не запускайте цикл обновления.

3. Найдите причину повреждения.
4. Проверьте кандидата без записи:

   ```sh
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
     /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false \
     --circuit-breaker --circuit-breaker-cold-start=seed --dry-run
   ```

   Ожидаемый результат: код выхода `0` и ожидаемое число префиксов.

5. Создайте новый baseline:

   ```sh
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
     /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false \
     --circuit-breaker --circuit-breaker-cold-start=seed
   ```

   Ожидаемый результат: код выхода `0`. Каталог состояния содержит один файл для каждого активного ключа.

6. Проверьте, что `/etc/georoute/ru.env` не задаёт `GEOROUTE_CIRCUIT_BREAKER_COLD_START=seed`. Значение по умолчанию — `fail`.

### 4.7 Принудительная ресинхронизация

> **Предупреждение:** `--force` запускает рабочий `frr-reload.py` даже при неизменном `frr.conf`. В режиме `incremental` он передаёт полный пакет префиксов через `vtysh -f`. При инциденте сначала убедитесь, что `vtysh -C -f /etc/frr/frr.conf` проходит без ошибок.

Если достаточно обычного обновления, не используйте `--force`. Выполните шаги 5 и 6 раздела 4.2.

1. Проверьте доступность источника и число префиксов с настройками экземпляра:

   ```sh
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
     /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false --dry-run
   ```

2. Запустите принудительное применение с настройками экземпляра:

   ```sh
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
     /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false --force
   ```

   Ожидаемый результат: `nft sets updated`, затем `frr.conf updated`.

## 5. Процедура — проверка применения IOS XE по SSH или расхождения подписанного фида

### 5.1 Определение ошибки применения IOS XE

1. Прочитайте запись `run failed` последнего цикла:

   ```sh
   sudo journalctl -u georoute@ru.service --no-pager -n 50
   ```

2. Найдите текст ошибки в таблице. Используйте первую подходящую строку:

| Текст ошибки | Состояние маршрутизатора | Действие |
|---|---|---|
| `iosxe apply prefix limit exceeded` | Не изменён | Проверьте число префиксов и `--iosxe-apply-max-prefixes` |
| `iosxe ssh preflight` | Не изменён | Проверьте адрес SSH, ключ `0600` и файл `known_hosts` |
| `iosxe preflight` | Не изменён | Исправьте некорректные записи в управляемом prefix-list или именных маршрутах |
| `iosxe archive or revert timer not supported` | Без изменений | Проверьте вывод `show archive` и права на обе команды проверки |
| `iosxe rollback timer already active` | Без изменений | Проверьте `show archive config rollback timer`. Дождитесь завершения чужой транзакции |
| `iosxe configure confirm failed or timed out` | Результат подтверждения неизвестен. Сохранение пропущено | Проверьте таймер и текущую конфигурацию до повтора |
| `iosxe ssh apply`, `iosxe apply rejected` | Текущая конфигурация может быть изменена и не сохранена | Перейдите к разделу 5.2 |
| `iosxe ssh postcheck`, `iosxe postcheck failed` | Текущая конфигурация может быть изменена и не сохранена | Перейдите к разделу 5.2 |
| `iosxe ssh save`, `iosxe save rejected` | Текущая конфигурация прошла проверку. Сохранение не подтверждено | Проверьте загрузочную конфигурацию на маршрутизаторе |

Перед повтором проверьте оба ответа IOS XE 17.x.

1. В выводе `show archive` найдите ровно одну строку `The next archive file will be named <scheme>:<name>`.
   Схема должна соответствовать `[A-Za-z0-9_-]+`, путь должен быть непустым, без пробельных и управляющих символов.
   Допустимы `bootflash:archive-1` и `flash:config-1`. Значения `-` и `bootflash:` недопустимы.
2. Строка `The maximum archive configurations allowed is <N>.` может отсутствовать в выводе Configuration Versioning
   или удалённого архива. Если строка есть, проверьте, что N — целое десятичное число от 1.
   Учитывайте строки с отступами. Повтор пути или лимита блокирует применение.
3. В выводе `show archive config rollback timer` проверьте точное совпадение с `%No Rollback Confirmed Change pending`
   ровно один раз. Не повторяйте применение при признаках активного таймера, сообщении `Archive feature not enabled`
   или другой диагностике с префиксом `%`, `[Failed]` или `Failed`.

### 5.2 Сравнение маршрутизатора с кандидатом

1. Создайте кандидата без подключения к маршрутизатору. Добавьте флаги источника, фильтров и имён `--iosxe-*` из неудачного запуска:

   ```sh
   georoute --country=RU --target=iosxe --mode=render --target-output=iosxe-ru.cfg
   ```

   Ожидаемый результат: код выхода `0` и файл `iosxe-ru.cfg`.

2. Прочитайте текущую конфигурацию на маршрутизаторе командой `show running-config`.
3. Сравните с кандидатом prefix-list, именные статические маршруты, route-map и блок BGP.
4. Перед восстановлением или повтором проверьте `show archive config rollback timer`. Не отменяйте чужой таймер.
   При ошибке применения дождитесь автоматического отката. GeoRoute пытается выполнить `configure revert now`,
   только если применение прошло успешно, а проверка конфигурации перед подтверждением завершилась ошибкой.
5. После `configure confirm` GeoRoute проверяет, что таймер неактивен, и повторно сверяет текущую конфигурацию с кандидатом.
   При ошибке любой проверки GeoRoute пропускает `write memory` и сохраняет прежнее базовое состояние circuit breaker.
   В аварийном режиме без таймера проверьте и восстановите конфигурацию вручную.
   Устраните оставшиеся расхождения в окно обслуживания. После повтора проверьте весь цикл.

### 5.3 Проверка расхождения подписанного фида

1. Проверьте подлинность фида по манифесту:

   ```sh
   georoute --verify-manifest=/var/lib/georoute/uz-feed.manifest --verify-feed=/var/lib/georoute/uz-feed.json --manifest-key-file=/etc/georoute/manifest.key
   ```

   Ожидаемый результат: код выхода `0`.

2. Если проверка завершилась ошибкой во время обновления, отбросьте прочитанные данные. После публикации снова проверьте всю пару.
3. При повторной ошибке не импортируйте фид. Проверьте, что оба файла создал один процесс и что ключ правильный.
4. Если журнал содержит `feed rollback failed`, остановите процесс публикации. Проверьте пару до его повторного запуска.

## 6. Итоговая проверка

1. Проверьте оба набора `nftables`:

   ```sh
   sudo nft list set inet pbr ru_v4
   sudo nft list set inet pbr ru_v6
   ```

   Ожидаемый результат: списки `elements` содержат префиксы страны.

2. Проверьте маршруты BGP в обоих семействах адресов:

   ```sh
   sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT' | head -n 20
   sudo vtysh -c 'show bgp ipv6 unicast route-map MARK-RU-EXIT' | head -n 20
   ```

   Ожидаемый результат: вывод содержит префиксы страны.

3. После завершённого цикла GeoRoute проверьте маркер последнего успешного цикла. Ручная перезагрузка FRR не записывает этот маркер:

   ```sh
   sudo cat /var/lib/georoute/last-success-ru
   ```

   Ожидаемый результат: одна отметка времени UTC, которая позже начала восстановления.

4. Проверьте таймер. В режиме демона вместо него проверьте `georoute@ru.service`:

   ```sh
   systemctl is-active georoute@ru.timer
   ```

   Ожидаемый вывод:

   ```text
   active
   ```

## 7. Откат

**Необратимо:** соседи могли уже обработать сообщения BGP UPDATE. Откат не возвращает пакеты, которые прошли по изменённым маршрутам. Успешный запуск с override переносит baseline на новое покрытие.

### 7.1 Возврат на один шаг

1. Сравните копию из раздела 1 с текущим файлом:

   ```sh
   sudo diff /etc/frr/frr.conf.YYYY-MM-DD /etc/frr/frr.conf
   ```

2. Проверьте, что оба набора `nftables` покрывают префиксы из копии. Если это не так, вместо этой процедуры выполните раздел 4.4.
3. Верните копию. Затем сравните оба файла:

   ```sh
   sudo cp -p /etc/frr/frr.conf.YYYY-MM-DD /etc/frr/frr.conf
   sudo cmp /etc/frr/frr.conf.YYYY-MM-DD /etc/frr/frr.conf
   ```

   Ожидаемый результат: `cmp` ничего не выводит, код выхода `0`.

4. Проверьте восстановленный файл:

   ```sh
   sudo /usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
   ```

5. Если проверка пройдена, перезагрузите FRR:

   ```sh
   sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
   ```

6. Выполните шаги 1 и 2 раздела 6, чтобы проверить `nftables` и FRR.
7. Выполняйте шаг 3 раздела 6 только после завершённого цикла GeoRoute. Ручная перезагрузка FRR не записывает `last-success-ru`.

### 7.2 Полный откат: вывод странового узла из трафика

> **Предупреждение:** Вывод узла отзывает все префиксы страны у соседей BGP и очищает локальные наборы PBR. Удалённые узлы переводят трафик на резервные выходы сразу после сходимости BGP.

1. Остановите и отключите таймер и службу, чтобы обновление не вернуло состояние:

   ```sh
   sudo systemctl disable --now georoute@ru.timer georoute@ru.service
   ```

2. Проверьте, что оба юнита неактивны:

   ```sh
   systemctl is-active georoute@ru.timer georoute@ru.service
   ```

   Ожидаемый вывод:

   ```text
   inactive
   inactive
   ```

   Служба в состоянии `failed` тоже остановлена. Не продолжайте, если строка содержит `active`, `activating` или `deactivating`.

3. Проверьте, что оба юнита отключены:

   ```sh
   systemctl is-enabled georoute@ru.timer georoute@ru.service
   ```

   Ожидаемый вывод:

   ```text
   disabled
   disabled
   ```

4. Очистите содержимое блоков маркеров в `/etc/frr/frr.conf`. Сохраните строки комментариев `! BEGIN-RU-FEED-*` и `! END-RU-FEED-*`.
5. Проверьте оба блока маркеров:

   ```sh
   sudo sed -n -e '/BEGIN-RU-FEED-V4/,/END-RU-FEED-V4/p' -e '/BEGIN-RU-FEED-V6/,/END-RU-FEED-V6/p' /etc/frr/frr.conf
   ```

   Ожидаемый результат: только четыре строки маркеров, без строк `network`.

6. Проверьте конфигурацию FRR:

   ```sh
   sudo /usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
   ```

   Ожидаемый результат: код выхода `0`. Планируемые изменения удаляют только управляемые строки `network`.

7. Сначала перезагрузите FRR, чтобы соседи прекратили передачу трафика до остановки локальной PBR:

   ```sh
   sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
   ```

8. Проверьте рабочую конфигурацию всех экземпляров BGP:

   ```sh
   sudo vtysh -c 'show running-config' | grep 'route-map MARK-RU-EXIT'
   ```

   Ожидаемый результат: только определение `route-map MARK-RU-EXIT permit`, без строк `network`. Пустой вывод не доказывает отзыв.

9. Выведите экземпляры BGP. Строка с `vrf <VRF>` называет VRF:

   ```sh
   sudo vtysh -c 'show running-config' | grep '^router bgp'
   ```

10. Выведите всех соседей в обоих семействах адресов. Повторите последние две команды для каждого VRF из шага 9:

    ```sh
    sudo vtysh -c 'show bgp ipv4 unicast summary'
    sudo vtysh -c 'show bgp ipv6 unicast summary'
    sudo vtysh -c 'show bgp vrf <VRF> ipv4 unicast summary'
    sudo vtysh -c 'show bgp vrf <VRF> ipv6 unicast summary'
    ```

11. Проверьте локальные таблицы BGP. Повторите последние две команды для каждого VRF:

    ```sh
    sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT'
    sudo vtysh -c 'show bgp ipv6 unicast route-map MARK-RU-EXIT'
    sudo vtysh -c 'show bgp vrf <VRF> ipv4 unicast route-map MARK-RU-EXIT'
    sudo vtysh -c 'show bgp vrf <VRF> ipv6 unicast route-map MARK-RU-EXIT'
    ```

    Ожидаемый результат: нет управляемых префиксов, которые анонсирует сам узел. В route-map нет условия `match`, поэтому вывод может содержать другие маршруты.

12. Проверьте маршруты, которые получает каждый сосед из шага 10. Выполните команду для каждого семейства адресов соседа. Прочитайте весь вывод:

    ```sh
    sudo vtysh -c 'show bgp ipv4 unicast neighbors 203.0.113.1 advertised-routes'
    sudo vtysh -c 'show bgp ipv6 unicast neighbors 2001:db8:200::1 advertised-routes'
    sudo vtysh -c 'show bgp vrf <VRF> ipv4 unicast neighbors <PEER> advertised-routes'
    sudo vtysh -c 'show bgp vrf <VRF> ipv6 unicast neighbors <PEER> advertised-routes'
    ```

    Ожидаемый результат: ни один вывод не содержит управляемых префиксов. Их список находится в блоках маркеров копии из раздела 1.

> **Обязательное условие:** Не очищайте `ru_v4` и `ru_v6`, пока у всех соседей во всех VRF не останется ноль управляемых префиксов IPv4 и IPv6. Ошибка команды или непроверенный сосед не выполняют условие. Если префикс остался, повторите шаги 5–12.

13. Очистите оба набора `nftables`:

    ```sh
    sudo nft flush set inet pbr ru_v4
    sudo nft flush set inet pbr ru_v6
    ```

14. Проверьте, что оба набора пусты:

    ```sh
    sudo nft list set inet pbr ru_v4
    sudo nft list set inet pbr ru_v6
    ```

    Ожидаемый результат: код выхода `0` у обеих команд. Каждый вывод содержит набор без списка `elements`.

### 7.3 Возврат узла в работу

Юнит загружает `/etc/georoute/ru.env`. Очищенные блоки маркеров отличаются от нового фида, поэтому `--force` здесь не нужен.

1. Запустите один цикл. В режиме демона вместо этого выполните `sudo systemctl enable --now georoute@ru.service` и пропустите шаги 2, 4 и 5:

   ```sh
   sudo systemctl start georoute@ru.service
   ```

2. Прочитайте результат:

   ```sh
   systemctl show georoute@ru.service --property=Result
   ```

   Ожидаемый вывод:

   ```text
   Result=success
   ```

3. Выполните шаги 1–3 раздела 6.
4. Включите таймер:

   ```sh
   sudo systemctl enable --now georoute@ru.timer
   ```

5. Проверьте таймер:

   ```sh
   systemctl is-active georoute@ru.timer
   ```

   Ожидаемый вывод:

   ```text
   active
   ```

## 8. Ловушки, которые стоили времени

Не выполнялся: ловушек не записано. Строки перечисляют виды сбоев, которые обнаруживают процедуры выше.

| № | Симптом | Причина | Исправление |
|---:|---|---|---|
| 1 | В `frr.conf` есть строки `network`, но в BGP нет маршрутов | FRR требует наличия каждой сети в RIB | Задать `no bgp network import-check` в `router bgp <ASN>` |
| 2 | Маршруты есть в BGP, но сосед их не получает | Исходящая `route-map` не разрешает community | Разрешить `CL-RU-EXIT` в исходящей `route-map` |
| 3 | Набор содержит адрес, но трафик использует основную таблицу | Нет правила для `fwmark 0x201` | Добавить `ip rule` из раздела 3.2 |
| 4 | После `rollback failed` файл `frr.conf` верен, но маршруты неверны | В FRR остаётся частичное обновление | Проверить оба набора, затем выполнить раздел 4.4 |
| 5 | `--force` не снимает блокировку circuit breaker | `--force` влияет только на обновление FRR | Выполнить раздел 4.5 |

## 9. Шпаргалка команд

```sh
# Check FRR
systemctl is-active frr
# Check the FRR configuration
sudo vtysh -C -f /etc/frr/frr.conf
# Back up the FRR configuration
sudo cp -p /etc/frr/frr.conf /etc/frr/frr.conf.YYYY-MM-DD
# Compare the backup with the source
sudo cmp /etc/frr/frr.conf /etc/frr/frr.conf.YYYY-MM-DD
# Check the source with the instance settings, without a change
sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
  /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false --dry-run
# Check the units
systemctl status georoute@ru.timer georoute@ru.service
# Read the log
journalctl -u georoute@ru.service --no-pager -n 50
# Read both marker blocks
sudo sed -n -e '/BEGIN-RU-FEED-V4/,/END-RU-FEED-V4/p' -e '/BEGIN-RU-FEED-V6/,/END-RU-FEED-V6/p' /etc/frr/frr.conf
# Check the country networks in the running FRR configuration
sudo vtysh -c 'show running-config' | grep 'route-map MARK-RU-EXIT'
# List the BGP instances and VRFs
sudo vtysh -c 'show running-config' | grep '^router bgp'
# List the IPv4 peers
sudo vtysh -c 'show bgp ipv4 unicast summary'
# List the IPv6 peers
sudo vtysh -c 'show bgp ipv6 unicast summary'
# List the IPv4 peers of a VRF
sudo vtysh -c 'show bgp vrf <VRF> ipv4 unicast summary'
# List the IPv6 peers of a VRF
sudo vtysh -c 'show bgp vrf <VRF> ipv6 unicast summary'
# Check the local IPv4 BGP routes
sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT'
# Check the local IPv6 BGP routes
sudo vtysh -c 'show bgp ipv6 unicast route-map MARK-RU-EXIT'
# Check the local IPv4 BGP routes of a VRF
sudo vtysh -c 'show bgp vrf <VRF> ipv4 unicast route-map MARK-RU-EXIT'
# Check the local IPv6 BGP routes of a VRF
sudo vtysh -c 'show bgp vrf <VRF> ipv6 unicast route-map MARK-RU-EXIT'
# Check the IPv4 routes advertised to one peer
sudo vtysh -c 'show bgp ipv4 unicast neighbors 203.0.113.1 advertised-routes'
# Check the IPv6 routes advertised to one peer
sudo vtysh -c 'show bgp ipv6 unicast neighbors 2001:db8:200::1 advertised-routes'
# Check the IPv4 routes advertised to one peer of a VRF
sudo vtysh -c 'show bgp vrf <VRF> ipv4 unicast neighbors <PEER> advertised-routes'
# Check the IPv6 routes advertised to one peer of a VRF
sudo vtysh -c 'show bgp vrf <VRF> ipv6 unicast neighbors <PEER> advertised-routes'
# Find an address in the set
sudo nft get element inet pbr ru_v4 '{ 198.51.100.10 }'
# Check the marked route lookup
ip -4 route get 198.51.100.10 mark 0x201
# Check the chain for a remaining trace rule
sudo nft -a list chain inet pbr prerouting
# Read the IPv4 set as JSON
sudo nft -j list set inet pbr ru_v4
# Read the IPv6 set as JSON
sudo nft -j list set inet pbr ru_v6
# Check the set restore batch from section 4.4
sudo nft -c -f /var/lib/georoute/ru-pbr.nft
# Restore both sets in one transaction
sudo nft -f /var/lib/georoute/ru-pbr.nft
# Run one standard refresh with the instance settings
sudo systemctl start georoute@ru.service
# Read the result of the refresh
systemctl show georoute@ru.service --property=Result
# Stop the instance
sudo systemctl stop georoute@ru.timer georoute@ru.service
# Force a resynchronization with the instance settings
sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
  /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false --force
# Accept one verified circuit breaker trip with the instance settings
sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
  /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false \
  --circuit-breaker --circuit-breaker-override
# Verify a signed feed
georoute --verify-manifest=/var/lib/georoute/uz-feed.manifest --verify-feed=/var/lib/georoute/uz-feed.json --manifest-key-file=/etc/georoute/manifest.key
# Disable the instance before a drain
sudo systemctl disable --now georoute@ru.timer georoute@ru.service
# Check that both units are inactive
systemctl is-active georoute@ru.timer georoute@ru.service
# Check that both units are disabled
systemctl is-enabled georoute@ru.timer georoute@ru.service
# Test the FRR configuration before a reload
sudo /usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
# Reload FRR
sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
# Flush the IPv4 set only after the hard gate in section 7.2
sudo nft flush set inet pbr ru_v4
# Flush the IPv6 set only after the hard gate in section 7.2
sudo nft flush set inet pbr ru_v6
# Check that the IPv4 set is empty
sudo nft list set inet pbr ru_v4
# Check that the IPv6 set is empty
sudo nft list set inet pbr ru_v6
```

## Ссылки

- [Руководство по развёртыванию](../deployment.md): исходное состояние юнитов, маркеров, наборов и `ip rule`.
- [Справочник конфигурации](../configuration.md): флаги, значения по умолчанию, проверки IOS XE и коды выхода.
- [Контракт circuit breaker](../circuit-breaker.md): причины, baseline и процедура холодного старта.
- [Справочник наблюдаемости](../observability.md): пробы, метрики и поля лога решений.
- [Подписанные манифесты](../manifest-and-diff.md): правила для ключа и автономная проверка фида.
- [Файл службы](../../../deploy/systemd/georoute@.service): тайм-ауты, capabilities и доступ к файлам.
