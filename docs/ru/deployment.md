---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Руководство по развёртыванию

Документ описывает пошаговую установку `georoute` на пограничный Linux-узел: настройку каркаса `nftables`, правил маршрутизации ядра, маркеров FRR и выбор между systemd-таймером и режимом демона.

## Предварительные требования

- Ядро Linux версии 5.10 или новее с поддержкой `nftables`.
- FRRouting (`frr`) версии 10.1 или новее с единым `/etc/frr/frr.conf`, включённым `bgpd` и утилитой `frr-reload.py`.
- Настроенные BGP-сессии с соседними маршрутизаторами или route reflector.

## Шаг 1 — Установка бинарного файла `georoute`

Установите пакет `.deb` или `.rpm` со страницы [GitHub Releases](https://github.com/ioplane/georoute/releases/latest) либо проверьте и распакуйте релизный архив:

```bash
curl -fsSLO https://github.com/ioplane/georoute/releases/latest/download/georoute_2.1.0_linux_amd64.tar.gz
curl -fsSLO https://github.com/ioplane/georoute/releases/latest/download/SHA256SUMS
grep georoute_2.1.0_linux_amd64.tar.gz SHA256SUMS | sha256sum -c -
tar -xzf georoute_2.1.0_linux_amd64.tar.gz
sudo install -m 0755 georoute /usr/local/bin/georoute
```

## Шаг 2 — Загрузка каркаса `nftables`

Установите [../../deploy/nftables/pbr.nft](../../deploy/nftables/pbr.nft). Сценарий идемпотентно очищает цепочки `prerouting` и `output` при повторной загрузке, не затрагивая элементы сетов `<cc>_v4` и `<cc>_v6`.

```bash
sudo install -d -m 0755 /etc/nft.d
sudo install -m 0644 deploy/nftables/pbr.nft /etc/nft.d/pbr.nft
sudo nft -f /etc/nft.d/pbr.nft
sudo nft list table inet pbr
```

## Шаг 3 — Настройка `ip rule` и таблицы маршрутизации `100`

Направьте пакеты с меткой `fwmark 0x201` в таблицу `100` с маршрутом по умолчанию через локальный аплинк (замените документационные адреса RFC 5737 / RFC 3849 на реальный шлюз узла):

```bash
sudo ip -4 rule add fwmark 0x201 lookup 100 priority 100
sudo ip -6 rule add fwmark 0x201 lookup 100 priority 100
sudo ip -4 route add default via 192.0.2.1 dev eth0 table 100
sudo ip -6 route add default via 2001:db8::1 dev eth0 table 100
```

## Шаг 4 — Подготовка маркеров в `frr.conf`

Перенесите блоки из [../../deploy/examples/frr-snippet.conf](../../deploy/examples/frr-snippet.conf) в `/etc/frr/frr.conf`:

1. Добавьте `no bgp network import-check` внутри `router bgp <ASN>`, чтобы FRR анонсировал префиксы страны без статических маршрутов в Zebra.
2. Разместите маркеры `! BEGIN-RU-FEED-V4` / `! END-RU-FEED-V4` и `! BEGIN-RU-FEED-V6` / `! END-RU-FEED-V6` с отступом в два пробела внутри соответствующих секций `address-family`.
3. Разрешите community `CL-RU-EXIT` (`64512:201`) в исходящих `route-map` к BGP-соседям (RFC 8212).

Проверьте и примените конфигурацию FRR:

```bash
sudo /usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
```

## Шаг 5 — Проверочный прогон `--dry-run` и первичная синхронизация

```bash
sudo georoute --country=RU --dry-run
sudo georoute --country=RU
```

Убедитесь, что сеты заполнены и маршруты передаются по BGP:

```bash
sudo nft list set inet pbr ru_v4 | head -n 20
sudo vtysh -c 'show bgp ipv4 unicast summary'
```

## Шаг 6 — Включение таймера systemd или режима демона

### Владелец файла и временные файлы загрузок

Дайте группе `frr` право читать `/etc/frr/frr.conf`, а также права записи и поиска в `/etc/frr`.
Служба использует `SupplementaryGroups=frr frrvty` для доступа к файлам и сокетам FRR.
Членства в группе недостаточно для передачи файла владельцу `frr:frr`.
В файле службы `CAP_CHOWN` входит в `CapabilityBoundingSet` и `AmbientCapabilities`.
`georoute` задаёт права на свой временный файл до смены владельца, поэтому `CAP_FOWNER` не требуется.
При ошибке `chown` программа удаляет временный файл и оставляет `frr.conf` без изменений.
См. [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html).

Для `--sources-cache-dir` укажите подкаталог `/var/lib/georoute`. Служба получает право записи через `StateDirectory`.
Используйте обычный каталог. Разрешите запись только службе.
`PrivateTmp=true` изолирует `/tmp` и `/var/tmp`. При остановке службы systemd очищает эти каталоги.
См. [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html).
Для каждой загрузки файла `georoute` создаёт подкаталог `.staging-*` (`0700`) внутри кэша.
После проверки программа публикует файл данных по SHA-256 (`.blob`), затем атомарно заменяет ссылку запроса (`.ref`).
Оба файла имеют права `0600`. Программа отсчитывает интервал обновления от времени изменения ссылки.
Программа игнорирует прежние имена файлов кэша, включая `asns.csv` и `table.jsonl` в `--bgptools-cache-dir`.
Для нового отпечатка учётных данных программа использует отдельную ссылку `.ref`. Имена файлов не содержат учётных данных.
После обновления программы или смены учётных данных заполните кэш перед запуском с `--dry-run`.
Контролируйте место на диске. Старые версии остаются доступны параллельным читателям.
Перед удалением файлов без ссылок остановите все экземпляры службы.
При ошибке программа удаляет временный файл. При загрузке без кэширования она удаляет его после чтения.
В режиме `--dry-run` программа не создаёт ни кэш, ни временный каталог. Без свежей записи кэша загрузка завершается ошибкой.

### Вариант А: Периодический таймер (`georoute@<cc>.timer`, рекомендуется)

```bash
sudo install -d -m 0750 /etc/georoute
sudo install -m 0640 deploy/systemd/georoute.env.example /etc/georoute/ru.env
sudo install -m 0644 deploy/systemd/georoute@.service /etc/systemd/system/georoute@.service
sudo install -m 0644 deploy/systemd/georoute@.timer /etc/systemd/system/georoute@.timer
sudo systemctl daemon-reload
sudo systemctl enable --now georoute@ru.timer
```

Для запуска второй страны (`UZ`) на том же узле создайте `/etc/georoute/uz.env` со строкой `GEOROUTE_COUNTRY=UZ`, добавьте сеты `uz_v4`/`uz_v6` и маркеры `UZ-FEED` и выполните `sudo systemctl enable --now georoute@uz.timer`.

Для разового запуска по таймеру не задавайте `--http-addr`. Процесс завершится без ожидания сигнала.

### Вариант Б: Постоянный демон с метриками Prometheus

1. Отключите таймер для выбранной страны:

   ```bash
   sudo systemctl disable --now georoute@ru.timer
   ```

2. Добавьте адрес локального HTTP-сервера и интервал обновления в `/etc/georoute/ru.env`:

   ```ini
   GEOROUTE_COUNTRY=RU
   GEOROUTE_HTTP_ADDR=127.0.0.1:9090
   GEOROUTE_REFRESH_INTERVAL=12h
   GEOROUTE_LOG_FORMAT=json
   ```

   Назначьте каждому экземпляру свой порт. Для HTTP требуется положительный `--refresh-interval`.
   Для профилирования задайте `GEOROUTE_ENABLE_PPROF=true` (`--enable-pprof`) только с `--http-addr` на loopback.
   Для IPv6 укажите `[::1]:9090`. При неверном сочетании параметров процесс завершается с кодом `2`.

3. Переключите сервис в `Type=simple` через override (`sudo systemctl edit georoute@ru.service`):

   ```ini
   [Service]
   Type=simple
   Restart=on-failure
   RestartSec=5s
   TimeoutStopSec=15s
   ```

4. Запустите демон и проверьте готовность:

   ```bash
   sudo systemctl enable --now georoute@ru.service
   curl -fsS http://127.0.0.1:9090/ready
   ```

   Если демон завершился с кодом `1` после ошибки HTTP-сервера, проверьте адрес и порт.
   Если `/ready` возвращает `503`, проверьте возраст маркера `last-success` и права на запись в его каталог.
