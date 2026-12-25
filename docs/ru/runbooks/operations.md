---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Эксплуатационный регламент (Runbook)

Регламент содержит пошаговые процедуры диагностики и восстановления узлов `georoute` для дежурного инженера. Каждый шаг указывает команду, ожидаемый результат и способ отката.

## Процедура 1 — BGP-сосед не получает страновые префиксы

1. Проверьте статус таймера или сервиса и журнал последнего цикла (на примере `ru`):

   ```bash
   systemctl status georoute@ru.timer georoute@ru.service
   journalctl -u georoute@ru.service --no-pager -n 50
   ```

   Ожидаемый результат: цикл завершился с кодом `0` и записью `frr.conf updated` или `frr.conf unchanged`.

2. Проверьте наличие строк `network` между маркерами в `/etc/frr/frr.conf`:

   ```bash
   sed -n '/BEGIN-RU-FEED-V4/,/END-RU-FEED-V4/p' /etc/frr/frr.conf | head -n 10
   ```

   Ожидаемый результат: внутри блока присутствуют строки `network <cidr> route-map MARK-RU-EXIT`.

3. Убедитесь, что включён `no bgp network import-check` и префиксы загружены в локальную RIB BGP:

   ```bash
   sudo vtysh -c 'show running-config' | grep -E 'import-check|MARK-RU-EXIT' | head -n 10
   sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT' | head -n 20
   ```

   Ожидаемый результат: маршруты присутствуют в таблице BGP. При отсутствии добавьте `no bgp network import-check` в секцию `router bgp <ASN>`.

4. Проверьте исходящие анонсы в сторону соседа:

   ```bash
   sudo vtysh -c 'show bgp ipv4 unicast neighbors 203.0.113.1 advertised-routes' | head -n 20
   ```

   Ожидаемый результат: список содержит страновые префиксы. Если список пуст, проверьте разрешение community `CL-RU-EXIT` в исходящем `route-map` соседа.

## Процедура 2 — Трафик не уходит через локальный страновой аплинк

1. Проверьте вхождение адреса назначения в interval-сет `nftables`:

   ```bash
   sudo nft get element inet pbr ru_v4 '{ 198.51.100.10 }'
   ```

   Ожидаемый результат: `nft` возвращает найденный интервал без ошибки.

2. Проверьте выбор таблицы `100` ядром при наличии метки `fwmark 0x201`:

   ```bash
   ip -4 route get 198.51.100.10 mark 0x201
   ```

   Ожидаемый результат: вывод указывает `table 100` и локальный шлюз. Иначе восстановите правило `ip -4 rule add fwmark 0x201 lookup 100 priority 100`.

3. Проверьте фактическое срабатывание правила временным счётчиком:

   ```bash
   sudo nft 'add rule inet pbr prerouting ip daddr 198.51.100.10 counter comment "georoute-trace"'
   sudo nft -a list chain inet pbr prerouting | grep georoute-trace
   ```

   Удалите временное правило по его `handle` после диагностики:

   ```bash
   sudo nft delete rule inet pbr prerouting handle <HANDLE>
   ```

## Процедура 3 — Принудительная ресинхронизация узла

> **Предупреждение:** Флаг `--force` запускает `frr-reload.py` (или полный пакет `vtysh -f` в режиме `incremental`) даже при неизменном `frr.conf`. Перед запуском убедитесь, что `vtysh -C -f /etc/frr/frr.conf` проходит без ошибок.

1. Выполните проверочный прогон без записи для контроля доступности источника:

   ```bash
   sudo georoute --country=RU --dry-run
   ```

2. Запустите принудительное применение:

   ```bash
   sudo georoute --country=RU --force
   ```

   Ожидаемый результат: в журнале появляются сообщения `nft sets updated` и `frr.conf updated`.

## Процедура 4 — Аварийный вывод странового узла из трафика (Drain)

> **Предупреждение:** Вывод узла отзывает все префиксы страны у BGP-соседей и очищает локальные сеты `nftables`. Соседние узлы переведут трафик на резервные выходы сразу после сходимости BGP.

1. Остановите таймер и сервис, чтобы исключить фоновое обновление:

   ```bash
   sudo systemctl disable --now georoute@ru.timer georoute@ru.service
   ```

2. Удалите строки `network` внутри маркеров `! BEGIN-RU-FEED-*` / `! END-RU-FEED-*` в `/etc/frr/frr.conf` (сохранив сами строки маркеров) и перезагрузите FRR **до** очистки `nftables`, чтобы сначала прекратить приток транзитного трафика:

   ```bash
   sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
   ```

3. Очистите сеты `nftables`:

   ```bash
   sudo nft flush set inet pbr ru_v4
   sudo nft flush set inet pbr ru_v6
   ```

4. Возврат в работу (откат): включите `georoute@ru.timer` и выполните `sudo georoute --country=RU --force`.
