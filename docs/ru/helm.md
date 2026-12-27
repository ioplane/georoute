---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
---

# Развёртывание GeoRoute в Kubernetes через Helm

Выберите Deployment для периодических обновлений и проверок по HTTP. Для запуска по расписанию выберите CronJob.
Чарт поддерживает вывод префиксов в файл, ленты GoBGP и конфигурации IOS XE. Удалённое применение доступно только для IOS XE.
Для локальных FRR и nftables используйте [руководство по развёртыванию на узле](deployment.md).

## Проверка чарта перед установкой

Скачайте из GitHub Release архив `georoute-2.3.0.tgz`, контрольную сумму `georoute-2.3.0.tgz.sha256`
и подпись `georoute-2.3.0.tgz.sha256.sigstore.json`. Подставьте версию своего релиза.
Проверьте подпись Cosign с OIDC GitHub Actions до проверки контрольной суммы.
Проверьте аттестации SLSA Build Provenance отдельно для архива и манифеста OCI.
У них разные дайджесты. При любой ошибке остановите установку.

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

Чтобы установить проверенный архив, выполните `helm install georoute ./georoute-2.3.0.tgz`.
Отдельно [проверьте образ GeoRoute](releasing.md) перед развёртыванием.

## Установка чарта из OCI

В примерах указана версия `2.3.0`. Выберите опубликованную версию. По умолчанию тег образа совпадает с `appVersion` чарта.

```bash
helm install georoute oci://ghcr.io/ioplane/charts/georoute --version 2.3.0
kubectl rollout status deployment/georoute
kubectl logs deployment/georoute
```

По умолчанию Deployment выводит список префиксов UZ в стандартный поток вывода каждые 12 часов.
Задайте двухбуквенный код страны в `georoute.country` и положительный интервал в `georoute.refreshInterval`.
Задайте `georoute.readyMaxAge` (по умолчанию `24h`) больше `georoute.refreshInterval`.
Deployment передаёт этот предел для проверки `/ready` через `GEOROUTE_READY_MAX_AGE`.
Оставьте запас времени на завершение следующего обновления, пока действует результат предыдущего.
Deployment использует одну реплику и стратегию `Recreate`, чтобы исключить одновременную запись при обновлении.

## Запуск CronJob по расписанию

Создайте PVC в пространстве имён выпуска. Сохраните эти [параметры](../../deploy/helm/georoute/values.yaml) в `values.yaml`.
Выделите каждому процессу записи своё имя выпуска и отдельный PVC.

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

```bash
helm install feeds oci://ghcr.io/ioplane/charts/georoute --version 2.3.0 -f values.yaml
kubectl get cronjob georoute-feeds
```

`concurrencyPolicy: Forbid` исключает одновременные запуски одного CronJob.
`backoffLimit: 0` и `restartPolicy: Never` отключают повторные попытки после сбоя.
Перед повторным применением конфигурации IOS XE проверьте состояние маршрутизатора.
CronJob не задаёт интервал обновления и предел давности для `/ready`, не запускает HTTP-сервер и не создаёт проверки и Service.
Без `existingClaim` файлы исчезнут при удалении пода.

## Настройка целей и секретов

ConfigMap передаёт несекретные параметры через [переменные окружения CLI](configuration.md).
Для `file` и `gobgp-feed` задайте `georoute.targetMode: render`.
Для GoBGP поместите непустой список защищённых префиксов в файл `protected.txt` в корне тома.
Укажите по одному каноническому CIDR в строке. Замените значения community и следующего узла из примера.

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

Для подписи создайте Secret в том же пространстве имён. Запишите в ключ `GEOROUTE_MANIFEST_KEY_HEX`
64 шестнадцатеричных символа. GeoRoute запишет `feed.manifest` рядом с лентой. Для работы без подписи
пропустите `manifestSecret`. Не передавайте секретные значения в параметрах Helm и аргументах команд.
После смены секрета перезапустите Deployment.

Для `iosxe` сначала проверьте подготовленную конфигурацию. Для применения задайте `georoute.targetMode: apply`,
`georoute.iosxeSSHHost`, `georoute.iosxeSSHUser` и `existingClaim`. Поместите обычные файлы
`id_ed25519` и `known_hosts` в корень тома. Проверьте ключ SSH узла по независимому каналу.
После монтирования тома закрытый ключ должен оставаться доступным для чтения UID 65532 с правами `0600`.
GeoRoute отклоняет символические ссылки и расширенные права доступа.

## Защита пода и мониторинг

- Под работает с UID и GID 65532, `fsGroup: 65532` и профилем seccomp `RuntimeDefault`.
  Контейнер сбрасывает все capabilities, запрещает повышение привилегий и монтирует корневую файловую систему только для чтения.
  Под монтирует тома для записи в `/var/lib/georoute` и `/tmp`. Монтирование токена ServiceAccount отключено.
- По умолчанию лимиты составляют `500m` CPU и `256Mi` памяти. На штатное завершение отведено 600 секунд.
- Deployment проверяет `/live` и `/ready` на порту `service.port` (по умолчанию 9090).
  Готовность требует недавнего успешного цикла. По умолчанию Service использует ClusterIP.
- Для сбора `/metrics` установите CRD ServiceMonitor, оставьте `service.enabled: true` и задайте
  `serviceMonitor.enabled: true`. Настройте Prometheus на выбор этого ServiceMonitor.
- Задайте `networkPolicy.enabled: true` в кластере с поддержкой NetworkPolicy.
  Политика разрешает исходящие DNS (UDP/TCP 53) и HTTPS (TCP 443) на любые адреса.
  Для применения конфигурации IOS XE добавьте правило SSH до маршрутизатора в `networkPolicy.extraEgress`.
  Входящие соединения разрешены только на HTTP-порт Deployment. У CronJob нет правил для входящих соединений.
- `podDisruptionBudget.enabled: true` задаёт `minAvailable: 1` для Deployment.
  При одной реплике это может заблокировать добровольное выселение пода при обслуживании узла.
