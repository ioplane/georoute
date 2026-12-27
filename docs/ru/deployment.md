---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "howto"
template: "templates/howto.md"
---

# Руководство по развёртыванию

Руководство предназначено для сетевых операторов, которые устанавливают `georoute` на выходной узел Linux. Оно показывает путь от проверенного релиза до синхронизации по расписанию. В итоге узел анонсирует префиксы страны и направляет подходящий трафик через локальный аплинк.

Для Kubernetes используйте [руководство по Helm](helm.md).

## Предварительные условия

- Ядро Linux версии 5.10 или новее с поддержкой `nftables`.
- FRRouting (`frr`) версии 10.1 или новее с единым `/etc/frr/frr.conf`, `bgpd` и `frr-reload.py`.
- Установленные сессии BGP с соседними узлами или route reflector.
- Право запускать `sudo` на узле.
- `cosign` и GitHub CLI (`gh`) на машине, где вы проверяете релиз.
- Рабочая копия тега релиза с каталогом `deploy/` или копии файлов из пакета (шаг 1).

## Обзор процедуры

```mermaid
flowchart TD
    Verify["Проверить подпись, контрольную сумму и происхождение"] --> Valid{"Все проверки пройдены?"}
    Valid -->|"Нет"| Stop["Остановиться и не устанавливать"]
    Valid -->|"Да"| Install["Установить бинарный файл или пакет"]
    Install --> Nft["Загрузить каркас nftables"]
    Nft --> Rule["Настроить ip rule и таблицу 100"]
    Rule --> Frr["Подготовить маркеры FRR"]
    Frr --> Dry{"Пробный запуск успешен?"}
    Dry -->|"Нет"| Fix["Устранить ошибку из журнала"]
    Fix --> Dry
    Dry -->|"Да"| Sync["Выполнить первую синхронизацию"]
    Sync --> Mode{"Какой режим работы нужен?"}
    Mode -->|"Запуски по расписанию"| Timer["Включить таймер systemd"]
    Mode -->|"Пробы HTTP и метрики"| Daemon["Запустить постоянный демон"]
```

## Шаг 1 — Установка `georoute`

Скачайте пакеты и архивы со страницы [GitHub Releases](https://github.com/ioplane/georoute/releases/latest). В примерах используется релиз `v2.3.0`.

| Система | Файл | Команда установки (от имени root) |
|---|---|---|
| Debian, Ubuntu | `.deb` | `apt install ./<PACKAGE>.deb` |
| RHEL, Fedora | `.rpm` | `dnf install ./<PACKAGE>.rpm` |
| Alpine Linux | `.apk` | `apk add --allow-untrusted ./<PACKAGE>.apk` |
| Arch Linux | `.pkg.tar.zst` | `pacman -U ./<PACKAGE>.pkg.tar.zst` |
| FreeBSD | `.pkg` | `pkg add georoute_2.3.0_freebsd_amd64.pkg` |
| Любой Linux | `.tar.gz` | См. шаги для архива ниже |

`--allow-untrusted` отключает проверку подписи в `apk`. Используйте этот флаг только после успешных проверок ниже. Шаги для `nftables` и systemd относятся только к Linux. Для FreeBSD используйте [руководство по выпуску](releasing.md).

### Проверка и установка архива

1. Скачайте архив, список контрольных сумм и файл его подписи:

   ```bash
   curl -fsSLO https://github.com/ioplane/georoute/releases/download/v2.3.0/georoute_2.3.0_linux_amd64.tar.gz
   curl -fsSLO https://github.com/ioplane/georoute/releases/download/v2.3.0/SHA256SUMS
   curl -fsSLO https://github.com/ioplane/georoute/releases/download/v2.3.0/SHA256SUMS.sigstore.json
   ```

2. Проверьте подпись Cosign для списка контрольных сумм:

   ```bash
   cosign verify-blob --bundle SHA256SUMS.sigstore.json \
     --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
     --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$' \
     SHA256SUMS
   ```

   Ожидаемый результат: код выхода `0`. При ошибке любой проверки остановите установку.

3. Проверьте контрольную сумму архива:

   ```bash
   grep georoute_2.3.0_linux_amd64.tar.gz SHA256SUMS | sha256sum -c -
   ```

   Ожидаемый результат: код выхода `0` и строка `OK` для архива:

   ```text
   georoute_2.3.0_linux_amd64.tar.gz: OK
   ```

4. Проверьте аттестацию SLSA Build Provenance:

   ```bash
   gh attestation verify georoute_2.3.0_linux_amd64.tar.gz --repo ioplane/georoute
   ```

   Ожидаемый результат: код выхода `0`.

5. Установите бинарный файл:

   ```bash
   tar -xzf georoute_2.3.0_linux_amd64.tar.gz
   sudo install -m 0755 georoute /usr/local/bin/georoute
   ```

6. Проверьте установленную версию:

   ```bash
   georoute --version
   ```

   Ожидаемый вывод:

   ```text
   2.3.0
   ```

### Проверка и установка пакета

Выполните шаги 1–4 с именем пакета вместо имени архива. Точное имя найдите в `SHA256SUMS`:

```bash
grep -E '\.(deb|rpm|apk|pkg\.tar\.zst|pkg)$' SHA256SUMS
```

Затем выполните команду установки из таблицы. Пакеты Linux устанавливают такие файлы:

| Файл | Путь |
|---|---|
| Бинарный файл | `/usr/local/bin/georoute` |
| Юниты systemd | `/usr/lib/systemd/system/georoute@.service`, `/usr/lib/systemd/system/georoute@.timer` |
| Пример настроек | `/etc/georoute/georoute.env.example` |
| Каркас `nftables` | `/etc/nft.d/pbr.nft.example` |
| Фрагмент FRR | `/usr/share/doc/georoute/frr-snippet.conf` |

При установке из пакета берите исходные файлы для следующих шагов по этим путям, а не из `deploy/`. Не копируйте юниты systemd на шаге 6.

## Шаг 2 — Загрузка каркаса `nftables` для маршрутизации по политикам

Установите [pbr.nft](../../deploy/nftables/pbr.nft) один раз. При повторной загрузке сценарий очищает только цепочки `prerouting` и `output`. Он сохраняет наборы интервалов `<cc>_v4` и `<cc>_v6`, которые заполняет `georoute`.

```bash
sudo install -d -m 0755 /etc/nft.d
sudo install -m 0644 deploy/nftables/pbr.nft /etc/nft.d/pbr.nft
sudo nft -f /etc/nft.d/pbr.nft
sudo nft list table inet pbr
```

Ожидаемый результат: таблица содержит наборы `ru_v4` и `ru_v6` и цепочки `prerouting` и `output`.

## Шаг 3 — Настройка `ip rule` и таблицы маршрутизации `100`

Направьте трафик с меткой `fwmark 0x201` в таблицу `100`. Её маршрут по умолчанию использует локальный страновой аплинк. Замените адреса из RFC 5737 и RFC 3849 на свой локальный шлюз:

```bash
sudo ip -4 rule add fwmark 0x201 lookup 100 priority 100
sudo ip -6 rule add fwmark 0x201 lookup 100 priority 100
sudo ip -4 route add default via 192.0.2.1 dev eth0 table 100
sudo ip -6 route add default via 2001:db8::1 dev eth0 table 100
```

После перезагрузки результат этих команд не сохраняется. Добавьте те же правила и маршруты в сетевую конфигурацию узла.

Проверьте правило и маршрут:

```bash
ip -4 rule show priority 100
ip -4 route show table 100
```

Ожидаемый результат: правило содержит `fwmark 0x201 lookup 100`. Таблица содержит маршрут по умолчанию через ваш шлюз.

## Шаг 4 — Подготовка маркеров FRR и `no bgp network import-check`

Перенесите [frr-snippet.conf](../../deploy/examples/frr-snippet.conf) в `/etc/frr/frr.conf`:

1. Включите `no bgp network import-check` в `router bgp <ASN>`. Тогда FRR анонсирует префиксы страны без статических маршрутов в Zebra.
2. Разместите маркеры `! BEGIN-RU-FEED-V4` / `! END-RU-FEED-V4` в блоке `address-family` для IPv4. Задайте отступ в два пробела.
3. Разместите маркеры `! BEGIN-RU-FEED-V6` / `! END-RU-FEED-V6` в блоке `address-family` для IPv6 с тем же отступом.
4. Разрешите `CL-RU-EXIT` (`64496:201`) в исходящих route-map соседей (RFC 8212).
5. Проверьте конфигурацию:

   ```bash
   sudo /usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
   ```

   Ожидаемый результат: код выхода `0`. Вывод перечисляет строки, которые изменит перезагрузка.

6. Перезагрузите FRR:

   ```bash
   sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
   ```

## Шаг 5 — Проверка с `--dry-run` и первая синхронизация

1. Проверьте источник и покрытие префиксов без записи:

   ```bash
   sudo georoute --country=RU --dry-run
   ```

   Ожидаемый результат: код выхода `0` и запись `dry-run summary` с числом префиксов.

> **Предупреждение:** Следующая команда меняет пересылку пакетов и анонсы BGP. Продолжайте только после успешного пробного запуска.

2. Выполните первую синхронизацию:

   ```bash
   sudo georoute --country=RU
   ```

   Ожидаемый результат: код выхода `0`. Журнал содержит `nft sets updated`, затем `frr.conf updated`.

## Шаг 6 — Включение таймера systemd или постоянного демона

### Владелец файла и временные файлы загрузок

Настройте доступ к файлам FRR:

- Дайте группе `frr` право читать `/etc/frr/frr.conf`, а также права записи и поиска в `/etc/frr`.
- Юнит задаёт `SupplementaryGroups=frr frrvty` для доступа к файлам и сокетам FRR.
- Членства в группе недостаточно для передачи файла владельцу `frr:frr`. Поэтому юнит включает `CAP_CHOWN` в `CapabilityBoundingSet` и `AmbientCapabilities`.
- `georoute` задаёт права на свой временный файл до смены владельца, поэтому `CAP_FOWNER` не нужен.
- При ошибке `chown` программа `georoute` удаляет временный файл и не меняет `frr.conf`. См. [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html).

Подготовьте кэш источников:

- Размещайте `--sources-cache-dir` внутри `/var/lib/georoute`. Это каталог `StateDirectory` с правом записи. Используйте обычный каталог, который может менять только служба.
- `PrivateTmp=true` изолирует `/tmp` и `/var/tmp`. При остановке службы systemd очищает эти каталоги. См. [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html).
- Для каждой загрузки файла `georoute` создаёт каталог `.staging-*` (`0700`) внутри кэша.
- После проверки программа публикует файл данных по SHA-256 (`.blob`). Затем она атомарно заменяет ссылку запроса (`.ref`).
- Оба файла имеют права `0600`. Время изменения ссылки задаёт отсчёт интервала обновления.
- `georoute` удаляет временные файлы при ошибке или после чтения загрузки без кэширования.

Обслуживайте кэш:

- `georoute` игнорирует прежние имена файлов кэша, включая `asns.csv` и `table.jsonl` в `--bgptools-cache-dir`.
- Для нового отпечатка учётных данных программа использует отдельную ссылку `.ref`. Имена файлов не содержат учётных данных.
- После обновления программы или смены учётных данных заполните кэш до запуска с `--dry-run`.
- `--dry-run` не создаёт ни один из этих каталогов и отклоняет загрузку файлов без свежей записи кэша.
- Контролируйте место на диске. Старые файлы данных остаются доступны параллельным читателям. Перед удалением файлов без ссылок остановите все экземпляры.

### Установка настроек и юнитов

Выполните эти шаги до варианта А или Б.

1. Установите настройки. Пропустите вторую команду, если `/etc/georoute/ru.env` существует, потому что она заменяет файл:

   ```bash
   sudo install -d -m 0750 /etc/georoute
   sudo install -m 0640 deploy/systemd/georoute.env.example /etc/georoute/ru.env
   ```

2. Установите юниты. Пропустите этот шаг, если их установил пакет Linux:

   ```bash
   sudo install -m 0644 deploy/systemd/georoute@.service /etc/systemd/system/georoute@.service
   sudo install -m 0644 deploy/systemd/georoute@.timer /etc/systemd/system/georoute@.timer
   sudo systemctl daemon-reload
   ```

3. Проверьте, что systemd находит оба юнита:

   ```bash
   systemctl cat georoute@ru.service georoute@ru.timer
   ```

   Ожидаемый результат: код выхода `0` и содержимое обоих юнитов.

4. Выберите один режим работы: вариант А для запусков по расписанию или вариант Б для демона.

### Вариант А: разовый запуск по таймеру (`georoute@<cc>.timer`, рекомендуется)

1. Включите таймер:

   ```bash
   sudo systemctl enable --now georoute@ru.timer
   ```

2. Проверьте таймер:

   ```bash
   systemctl is-active georoute@ru.timer
   ```

   Ожидаемый вывод:

   ```text
   active
   ```

Таймер запускает цикл через 5 минут после загрузки, затем каждые 12 часов. Случайная задержка составляет до 30 минут. Для запуска по таймеру не задавайте `--http-addr`. Процесс завершается после каждого цикла без ожидания сигнала.

Чтобы добавить вторую страну (`UZ`) на тот же узел:

1. Создайте `/etc/georoute/uz.env` со строкой `GEOROUTE_COUNTRY=UZ`.
2. Добавьте наборы `uz_v4`/`uz_v6` с правилами маркировки и маркеры `UZ-FEED`.
3. Включите второй таймер:

   ```bash
   sudo systemctl enable --now georoute@uz.timer
   ```

### Вариант Б: постоянный демон с метриками Prometheus на `/metrics`

1. Отключите таймер для этого экземпляра страны:

   ```bash
   sudo systemctl disable --now georoute@ru.timer
   ```

2. Добавьте адрес на loopback и интервал обновления в `/etc/georoute/ru.env`:

   ```ini
   GEOROUTE_COUNTRY=RU
   GEOROUTE_HTTP_ADDR=127.0.0.1:9090
   GEOROUTE_REFRESH_INTERVAL=12h
   GEOROUTE_LOG_FORMAT=json
   ```

   Назначьте каждому экземпляру свой порт. Для HTTP нужен положительный `--refresh-interval`.
   Для локального профилирования задайте `GEOROUTE_ENABLE_PPROF=true` (`--enable-pprof`) только с `--http-addr` на loopback.
   Для IPv6 укажите `[::1]:9090`. При неверном сочетании параметров процесс завершается с кодом `2`.

3. Откройте drop-in systemd командой `sudo systemctl edit georoute@ru.service` и задайте `Type=simple`:

   ```ini
   [Service]
   Type=simple
   Restart=on-failure
   RestartSec=5s
   ```

4. Запустите демон:

   ```bash
   sudo systemctl enable --now georoute@ru.service
   ```

5. После первого успешного цикла проверьте готовность:

   ```bash
   curl -fsS http://127.0.0.1:9090/ready
   ```

   Ожидаемый результат: код выхода `0`.

   Если демон завершился с кодом `1` после ошибки HTTP, проверьте адрес и порт.
   Если `/ready` возвращает `503`, проверьте возраст `last-success` и право записи в его каталог.

## Проверка

1. Убедитесь, что набор содержит префиксы:

   ```bash
   sudo nft list set inet pbr ru_v4 | head -n 20
   ```

   Ожидаемый результат: список `elements` содержит префиксы страны.

2. Убедитесь, что сессии BGP установлены:

   ```bash
   sudo vtysh -c 'show bgp ipv4 unicast summary'
   ```

   Ожидаемый результат: у каждого соседа указано число префиксов, а не состояние сессии.

3. Убедитесь, что ядро выбирает таблицу `100` для пакета с меткой:

   ```bash
   ip -4 route get 198.51.100.10 mark 0x201
   ```

   Ожидаемый результат: вывод содержит `table 100` и шлюз локального аплинка.

Если проверка не пройдена, используйте [эксплуатационный runbook](runbooks/operations.md).

## Откат и очистка

> **Предупреждение:** Откат отзывает префиксы страны у соседей BGP. Соседи обрабатывают отзыв сразу, и отменить его нельзя.

1. Выведите узел из трафика по разделу 7.2 [эксплуатационного runbook](runbooks/operations.md). Он останавливает юниты, отзывает маршруты и очищает наборы в безопасном порядке.
2. Удалите правила выбора таблицы:

   ```bash
   sudo ip -4 rule del fwmark 0x201 lookup 100 priority 100
   sudo ip -6 rule del fwmark 0x201 lookup 100 priority 100
   ```

3. Удалите маршруты по умолчанию из таблицы `100`:

   ```bash
   sudo ip -4 route del default table 100
   sudo ip -6 route del default table 100
   ```

Ожидаемый результат: узел использует только основную таблицу маршрутизации. Настройки и кэш остаются на месте.

## Связанные документы

- [Справочник конфигурации](configuration.md): флаги, переменные, значения по умолчанию и коды выхода.
- [Справочник наблюдаемости](observability.md): пробы, метрики и поля журнала.
- [Руководство по выпуску](releasing.md): полная проверка артефактов и работа во FreeBSD.
