---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "runbook"
template: "../templates/runbook.md"
---

# Runbook: `<сценарий>` (`<среда>`)

Runbook предназначен для дежурных операторов среды `<среда>`. Он меняет настройки одного экземпляра страны на одном выходном узле. В итоге экземпляр работает с новыми настройками или снова использует прежние.

> Указание: Замените все значения в угловых скобках. Пример меняет `/etc/georoute/ru.env`. Сохраните все разделы, их номера и порядок. В неприменимом разделе напишите `не требуется`. Удалите все указания.

| Свойство | Значение |
|---|---|
| Узел | `<HOST>` |
| Экземпляр | `georoute@ru` |
| Проверенный путь | `<исходное состояние> → <целевое состояние>` |
| Длительность | `<минуты>` |
| Последнее выполнение | Не выполнялся |

```mermaid
flowchart TD
    Pre["Раздел 1: выполнить предварительные проверки"] --> PreOK{"Все проверки пройдены?"}
    PreOK -->|"Нет"| Stop["Остановиться без изменений"]
    PreOK -->|"Да"| Change["Раздел 2: изменить настройки и запустить один цикл"]
    Change --> ChangeOK{"Результат success?"}
    ChangeOK -->|"Да"| Post["Раздел 3: выполнить итоговые проверки"]
    ChangeOK -->|"Нет"| LogCheck{"Журнал сообщает об ошибке отката?"}
    LogCheck -->|"Да"| Escalate["Не запускать таймер и эскалировать"]
    LogCheck -->|"Нет"| Restore["Раздел 4: вернуть прежние настройки"]
    Post --> PostOK{"Все проверки пройдены?"}
    PostOK -->|"Да"| Done["Завершить работу"]
    PostOK -->|"Нет"| Restore
```

## 0. Правила без исключений

> Указание: Перечислите условия, нарушение которых ломает процедуру.

1. Не начинайте работу, если предварительная проверка не пройдена.
2. Не меняйте одновременно другой экземпляр страны.
3. Если журнал содержит `rollback failed`, не запускайте таймер и эскалируйте проблему.
4. Не помещайте токены и содержимое ключей в задачу или журнал.

## 1. Предварительные проверки

> Указание: Прочитайте рабочее состояние. Создайте резервную копию и докажите её пригодность.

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

3. Создайте резервную копию настроек. Замените `YYYY-MM-DD` текущей датой:

   ```sh
   sudo cp -p /etc/georoute/ru.env /etc/georoute/ru.env.YYYY-MM-DD
   ```

4. Сравните копию с исходным файлом:

   ```sh
   sudo cmp /etc/georoute/ru.env /etc/georoute/ru.env.YYYY-MM-DD
   ```

   Ожидаемый результат: вывода нет, код выхода `0`.

## 2. Процедура

> Указание: Помещайте команды в блоки `sh`, вывод — в блоки `text`. После каждой команды, которая меняет систему, поставьте проверку. Назовите условие продолжения.

### 2.1 Остановка расписания и установка настроек

1. Остановите таймер:

   ```sh
   sudo systemctl stop georoute@ru.timer
   ```

2. Проверьте таймер:

   ```sh
   systemctl is-active georoute@ru.timer
   ```

   Ожидаемый вывод:

   ```text
   inactive
   ```

3. Установите проверенный файл настроек:

   ```sh
   sudo install -m 0600 <NEW_ENV_FILE> /etc/georoute/ru.env
   ```

4. Сравните оба файла:

   ```sh
   sudo cmp <NEW_ENV_FILE> /etc/georoute/ru.env
   ```

   Ожидаемый результат: вывода нет, код выхода `0`.

### 2.2 Запуск одного цикла

> **Предупреждение:** Следующая команда может изменить анонсы BGP и пересылку пакетов. Продолжайте только после успешного раздела 2.1.

1. Запустите один цикл:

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

   Если результат другой, прочитайте журнал до перехода к разделу 4:

   ```sh
   sudo journalctl -u georoute@ru.service --no-pager -n 50
   ```

## 3. Итоговая проверка

> Указание: Подтвердите результат в control plane и data plane.

1. Проверьте оба набора:

   ```sh
   sudo nft list set inet pbr ru_v4
   sudo nft list set inet pbr ru_v6
   ```

   Ожидаемый результат: списки `elements` содержат префиксы обоих семейств адресов.

2. Проверьте маршруты BGP в обоих семействах адресов:

   ```sh
   sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT'
   sudo vtysh -c 'show bgp ipv6 unicast route-map MARK-RU-EXIT'
   ```

   Ожидаемый результат: вывод содержит префиксы страны.

3. Запустите таймер:

   ```sh
   sudo systemctl start georoute@ru.timer
   ```

4. Проверьте таймер:

   ```sh
   systemctl is-active georoute@ru.timer
   ```

   Ожидаемый вывод:

   ```text
   active
   ```

## 4. Откат

> Указание: Опишите возврат на один шаг и полный откат. Назовите каждый необратимый шаг.

**Необратимо:** соседи могли уже обработать новые сообщения BGP UPDATE. Откат не возвращает пакеты, которые прошли по изменённым маршрутам.

### 4.1 Возврат на один шаг

Если раздел 2.2 не начат, выполните шаги 1 и 2 раздела 4.2. Затем запустите таймер, как описано в разделе 3.

### 4.2 Полный откат

1. Верните прежние настройки:

   ```sh
   sudo cp -p /etc/georoute/ru.env.YYYY-MM-DD /etc/georoute/ru.env
   ```

2. Сравните оба файла:

   ```sh
   sudo cmp /etc/georoute/ru.env.YYYY-MM-DD /etc/georoute/ru.env
   ```

   Ожидаемый результат: вывода нет, код выхода `0`.

3. Запустите один цикл с прежними настройками:

   ```sh
   sudo systemctl start georoute@ru.service
   ```

4. Повторите все проверки из раздела 3.

Цикл читает текущие данные источника. Поэтому список префиксов может отличаться от списка до изменения.

## 5. Ловушки, которые стоили времени

> Указание: Записывайте только ловушки, которые возникли при выполнении. Если runbook не выполнялся, напишите `Не выполнялся: ловушек не записано`. Строка ниже показывает формат.

| № | Симптом | Причина | Исправление |
|---:|---|---|---|
| 1 | В FRR есть строки `network`, но в BGP нет маршрутов | FRR требует наличия каждой сети в RIB | Задать `no bgp network import-check` в `router bgp <ASN>` |

## 6. Шпаргалка команд

> Указание: Сохраните один блок `sh`. Непосредственно над каждой командой поставьте отдельную строку `# <comment>`. Используйте те же команды, что и в разделах выше.

```sh
# Check FRR
systemctl is-active frr
# Check the FRR configuration
sudo vtysh -C -f /etc/frr/frr.conf
# Back up the settings
sudo cp -p /etc/georoute/ru.env /etc/georoute/ru.env.YYYY-MM-DD
# Compare the backup with the source
sudo cmp /etc/georoute/ru.env /etc/georoute/ru.env.YYYY-MM-DD
# Stop the timer
sudo systemctl stop georoute@ru.timer
# Check the timer state
systemctl is-active georoute@ru.timer
# Install the new settings
sudo install -m 0600 <NEW_ENV_FILE> /etc/georoute/ru.env
# Compare the installed settings with the reviewed file
sudo cmp <NEW_ENV_FILE> /etc/georoute/ru.env
# Run one cycle
sudo systemctl start georoute@ru.service
# Read the result
systemctl show georoute@ru.service --property=Result
# Read the log
sudo journalctl -u georoute@ru.service --no-pager -n 50
# Check the IPv4 set
sudo nft list set inet pbr ru_v4
# Check the IPv6 set
sudo nft list set inet pbr ru_v6
# Check the IPv4 BGP routes
sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT'
# Check the IPv6 BGP routes
sudo vtysh -c 'show bgp ipv6 unicast route-map MARK-RU-EXIT'
# Start the timer
sudo systemctl start georoute@ru.timer
# Roll back the settings
sudo cp -p /etc/georoute/ru.env.YYYY-MM-DD /etc/georoute/ru.env
# Compare the restored settings with the backup
sudo cmp /etc/georoute/ru.env.YYYY-MM-DD /etc/georoute/ru.env
```

## Ссылки

> Указание: Объясните, чем полезна каждая ссылка.

- [Эксплуатационный регламент](../runbooks/operations.md): диагностика неудачного цикла и прерванного обновления.
- [Справочник конфигурации](../configuration.md): имена и значения по умолчанию всех настроек.
- [Файл службы](../../../deploy/systemd/georoute@.service): тайм-ауты, capabilities и доступ к файлам.
