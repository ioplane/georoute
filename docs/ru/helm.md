---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "howto"
template: "templates/howto.md"
---

# Развёртывание GeoRoute в Kubernetes через Helm

Руководство предназначено для операторов Kubernetes, которые запускают GeoRoute в кластере. Оно показывает, как проверить, установить и настроить чарт Helm. В итоге защищённый под создаёт префиксные фиды по расписанию или применяет их на удалённом маршрутизаторе IOS XE.

Чарт создаёт файлы префиксов, фиды GoBGP и конфигурации IOS XE. Удалённое применение поддерживает только IOS XE. Для локальных FRR и `nftables` используйте [руководство по развёртыванию на узле](deployment.md).

## Предварительные условия

- `helm` с поддержкой реестров OCI и `kubectl` с доступом к целевому пространству имён.
- `cosign`, `sha256sum` и GitHub CLI (`gh`) для проверки.
- Доступ по HTTPS из кластера к источнику префиксов и к `ghcr.io`.
- Отдельный PersistentVolumeClaim (PVC) для каждого процесса записи, который должен хранить файлы.

## Выбор режима работы

Используйте Deployment для периодических обновлений и проб HTTP. Используйте CronJob для одного запуска по расписанию.

```mermaid
flowchart TD
    Source{"Какой источник чарта?"}
    Source -->|"Архив релиза"| Archive["Проверить подпись Cosign, контрольную сумму и происхождение"]
    Source -->|"Реестр OCI"| OCI["Проверить происхождение и подпись Cosign манифеста"]
    Archive --> Valid{"Все проверки пройдены?"}
    OCI --> Valid
    Valid -->|"Нет"| Stop["Остановиться и не устанавливать"]
    Valid -->|"Да"| Mode{"Значение mode?"}
    Mode -->|"deployment"| Deploy["Одна реплика, стратегия Recreate, внутренний интервал обновления"]
    Mode -->|"cronjob"| Cron["Один под на запуск, concurrencyPolicy Forbid"]
    Deploy --> Probes["Пробы HTTP, метрики и Service"]
    Cron --> NoRetry["backoffLimit 0 и restartPolicy Never: повторов после сбоя нет"]
```

| Свойство | Deployment | CronJob |
|---|---|---|
| Расписание | `georoute.refreshInterval` | `cronjob.schedule` |
| Сервер HTTP, пробы и Service | Да | Нет |
| Одновременные запуски | Одна реплика с `Recreate` | `concurrencyPolicy: Forbid` |
| После неудачного цикла | Выполняется следующее обновление | Повторов до следующего запуска по расписанию нет |

## Проверка чарта перед установкой

Диаграмма показывает, как из одного проверенного коммита получаются файлы релиза, чарт, данные о происхождении и подписи.

![Цепочка поставки релиза georoute от merge request до подписанных артефактов](../assets/release-supply-chain.svg)

1. Скачайте три файла из GitHub Releases. Подставьте свою версию:

   - архив `georoute-2.3.0.tgz`
   - контрольную сумму `georoute-2.3.0.tgz.sha256`
   - файл подписи `georoute-2.3.0.tgz.sha256.sigstore.json`

2. Проверьте подпись Cosign с OIDC GitHub Actions до проверки контрольной суммы.
3. Проверьте SLSA Build Provenance отдельно для архива и манифеста OCI. У них разные дайджесты.

При любой ошибке остановите установку:

```bash
cosign verify-blob --bundle georoute-2.3.0.tgz.sha256.sigstore.json \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$' \
  georoute-2.3.0.tgz.sha256
sha256sum -c georoute-2.3.0.tgz.sha256
gh attestation verify georoute-2.3.0.tgz --repo ioplane/georoute
gh attestation verify oci://ghcr.io/ioplane/charts/georoute:2.3.0 --repo ioplane/georoute
cosign verify ghcr.io/ioplane/charts/georoute:2.3.0 \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$'
```

Ожидаемый результат: каждая команда завершается с кодом `0`. Проверка контрольной суммы выводит строку:

```text
georoute-2.3.0.tgz: OK
```

Перед развёртыванием отдельно [проверьте образ GeoRoute](releasing.md).

## Установка чарта

В примерах используется релиз `2.3.0`. Выберите опубликованную версию. По умолчанию тег образа совпадает с `appVersion` чарта.

Установите проверенный архив:

```bash
helm install georoute ./georoute-2.3.0.tgz
```

Или установите чарт из реестра OCI:

```bash
helm install georoute oci://ghcr.io/ioplane/charts/georoute --version 2.3.0
kubectl rollout status deployment/georoute
kubectl logs deployment/georoute
```

Ожидаемый результат: развёртывание завершается после первого успешного цикла. Журнал содержит список префиксов UZ.

По умолчанию Deployment выводит список префиксов UZ в stdout каждые 12 часов. Задайте значения для своей установки:

- Укажите двухбуквенный код страны в `georoute.country`.
- Укажите положительный интервал в `georoute.refreshInterval`.
- Задайте `georoute.readyMaxAge` (по умолчанию `24h`) больше `georoute.refreshInterval`. Deployment передаёт этот предел для `/ready` через `GEOROUTE_READY_MAX_AGE`.
- Оставьте запас времени, чтобы следующее обновление завершилось до истечения срока последнего успешного.

Deployment использует одну реплику и стратегию `Recreate`, чтобы исключить одновременную запись при обновлении.

## Запуск CronJob по расписанию

1. Создайте PVC в пространстве имён выпуска. Выделите каждому процессу записи своё имя выпуска и отдельный PVC.
2. Сохраните эти значения в `values.yaml`. Чарт содержит все [значения по умолчанию](../../deploy/helm/georoute/values.yaml).

   ```yaml
   mode: cronjob
   cronjob:
     schedule: "15 */6 * * *"
   existingClaim: georoute-state
   georoute:
     country: UZ
     target: file
     targetMode: render
     targetOutput: /var/lib/georoute/prefixes.txt
   ```

3. Установите чарт:

   ```bash
   helm install feeds oci://ghcr.io/ioplane/charts/georoute --version 2.3.0 -f values.yaml
   kubectl get cronjob georoute-feeds
   ```

   Ожидаемый результат: CronJob `georoute-feeds` имеет расписание `15 */6 * * *`.

Свойства CronJob:

- `concurrencyPolicy: Forbid` исключает одновременные запуски одного CronJob.
- `backoffLimit: 0` и `restartPolicy: Never` отключают повторы после сбоя. Перед повторным применением IOS XE проверьте состояние маршрутизатора.
- CronJob не задаёт интервал обновления и предел давности для `/ready`. В нём нет сервера HTTP, проб и Service.
- Без `existingClaim` под теряет файлы при удалении.

## Настройка целей и секретов

ConfigMap передаёт несекретные значения через [переменные окружения CLI](configuration.md). Для `file` и `gobgp-feed` задайте `georoute.targetMode: render`.

### Фид GoBGP и подпись

1. Поместите непустой список защищённых CIDR в `protected.txt` в корне PVC. Указывайте по одному каноническому CIDR в строке.
2. Задайте значения цели. Замените community и next hop из примера:

   ```yaml
   existingClaim: georoute-state
   georoute:
     target: gobgp-feed
     targetOutput: /var/lib/georoute/feed.json
     gobgpCommunity: "64496:201"
     gobgpLocalPref: 200
     gobgpNextHop: 192.0.2.1
     manifestSecret: georoute-signing
   ```

3. Для подписи создайте Secret в том же пространстве имён. Запишите в его ключ `GEOROUTE_MANIFEST_KEY_HEX` 64 шестнадцатеричных символа.
4. После смены секрета перезапустите Deployment.

GeoRoute записывает `feed.manifest` рядом с фидом. Для работы без подписи не задавайте `manifestSecret`. Не передавайте секретные значения в параметрах Helm и аргументах команд.

### Применение на IOS XE

> **Предупреждение:** Режим apply меняет текущую конфигурацию маршрутизатора. Сначала проверьте подготовленного кандидата.

1. Для цели `iosxe` задайте `georoute.targetMode: apply`, `georoute.iosxeSSHHost`, `georoute.iosxeSSHUser` и `existingClaim`.
2. Поместите обычные файлы `id_ed25519` и `known_hosts` в корень PVC.
3. Проверьте ключ узла SSH по независимому каналу.
4. Убедитесь, что после монтирования тома UID 65532 может читать закрытый ключ с правами `0600`.

GeoRoute отклоняет символические ссылки и более широкие права доступа.

## Защита пода и мониторинг

Чарт задаёт этот контекст безопасности для пода и контейнера (`65532:65532`):

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  fsGroup: 65532
  fsGroupChangePolicy: OnRootMismatch
  seccompProfile:
    type: RuntimeDefault
containers:
  - name: georoute
    securityContext:
      readOnlyRootFilesystem: true
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
```

- Под работает с UID и GID 65532, `fsGroup: 65532` и профилем seccomp `RuntimeDefault`.
- Контейнер сбрасывает все capabilities, запрещает повышение привилегий и использует корневую файловую систему только для чтения.
- Под монтирует тома для записи в `/var/lib/georoute` и `/tmp`. Монтирование токена ServiceAccount отключено.
- По умолчанию лимиты составляют `500m` CPU и `256Mi` памяти. На штатное завершение отведено 600 секунд.
- Deployment проверяет `/live` и `/ready` на порту `service.port` (по умолчанию 9090). Готовность требует недавнего успешного цикла. По умолчанию Service использует ClusterIP.
- Для сбора `/metrics` установите CRD ServiceMonitor, оставьте `service.enabled: true` и задайте `serviceMonitor.enabled: true`. Настройте Prometheus на выбор этого ServiceMonitor.
- `podDisruptionBudget.enabled: true` задаёт `minAvailable: 1` для Deployment. При одной реплике это может заблокировать добровольное выселение пода при обслуживании узла.

Задайте `networkPolicy.enabled: true` в кластере, который применяет NetworkPolicy:

- Политика разрешает исходящие DNS (UDP/TCP 53) и HTTPS (TCP 443) на любые адреса.
- Для применения на IOS XE добавьте правило SSH до маршрутизатора в `networkPolicy.extraEgress`.
- Входящие соединения разрешены только на порт HTTP Deployment. У CronJob нет правил для входящих соединений.

## Проверка

Проверьте контекст безопасности и образ работающего Deployment:

```bash
kubectl get deployment georoute -o jsonpath='{.spec.template.spec.securityContext.runAsUser} {.spec.template.spec.containers[0].image}{"\n"}'
```

Ожидаемый вывод для значений по умолчанию:

```text
65532 ghcr.io/ioplane/georoute:2.3.0
```

При ошибке пробы или цикла используйте [справочник наблюдаемости](observability.md).

## Откат и очистка

1. Найдите предыдущую ревизию:

   ```bash
   helm history georoute
   ```

2. Вернитесь к этой ревизии:

   ```bash
   helm rollback georoute <REVISION>
   ```

3. Чтобы удалить выпуск, выполните команду:

   ```bash
   helm uninstall georoute
   ```

Ожидаемый результат: Helm удаляет ресурсы чарта. Внешний PVC из `existingClaim` остаётся на месте. Откат не восстанавливает конфигурацию маршрутизатора, которую изменило применение IOS XE.
