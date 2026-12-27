---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
---

# Протокол двуххостового зеркалирования и выпуска релизов

Этот контракт определяет порядок поддержания идентичной линейной истории Git между основным репозиторием планирования (`origin`) и публичным зеркалом распространения (`github`, `https://github.com/ioplane/georoute`), прохождения обязательных проверок на релизных pull request и публикации релизных артефактов с контрольными суммами `SHA-256` и CycloneDX/SPDX SBOM без дублирующего запуска издателя.

## Архитектура и поток выпуска

```mermaid
flowchart LR
    Topic["Тематическая ветка (<type>/<slug>)"] -->|"make podman-ci"| FFMerge["Fast-Forward слияние в origin (merge_method=ff)"]
    FFMerge -->|"git push github main"| Mirror["GitHub main (requiresLinearHistory: true)"]
    Mirror --> VerifyMain["release-please.yml: Проверки перед тегом + Pending-Head и Tip Guard"]
    VerifyMain --> RP["Release Please (удержание Draft PR до GA-аудита)"]
    RP -->|"gh workflow run ci.yml --ref release-please--branches--main"| PRChecks["Обязательные проверки (2/2 SUCCESS)"]
    PRChecks -->|"Очистка CHANGELOG + Ready + Merge"| Tag["Тег vX.Y.Z + GitHub Release (связанный по SHA)"]
    Tag --> GoReleaser["Единственный издатель: GoReleaser архивы, deb/rpm/apk/archlinux/pkg, SHA256SUMS, SBOM, GHCR OCI"]
    GoReleaser --> Helm["cmd/cimetadata helm-publish"]
    Helm --> Attest["SLSA Build Provenance"] --> Sign["cmd/cimetadata cosign-sign"]
    GoReleaser -.->|"При частичном сбое: release.yml workflow_dispatch"| Recovery["Проверенное восстановление и аудит комплекта артефактов"]
```

## 1. Линейное слияние и привязка личности автора

1. **Согласованность fast-forward слияний:** В основном проекте планирования (`origin`) включены `merge_method=ff` и `autoclose_referenced_issues=true`. Поскольку конвейеры CI выполняются на раннерах GitHub Actions Blacksmith без отслеживаемого `.gitlab-ci.yml`, параметр `only_allow_merge_if_pipeline_succeeds` на `origin` имеет значение `false`: каждый MR обязан пройти `make podman-ci` в закреплённом контейнерном образе до fast-forward слияния и подтвердить статус `SUCCESS` в GitHub Actions сразу после зеркалирования.
2. **Привязка учётной записи автора:** Перед каждым коммитом и отправкой изменений проверьте почту автора Git и активную сессию GitHub CLI, чтобы один и тот же линейный SHA привязывался к аккаунту `@dantte-lp` на обоих хостах:

   ```bash
   git config --show-origin --show-scope --get user.email
   gh auth status --hostname github.com
   ```

   Для коммитов используется `Pavel Lavrukhin <46395539+dantte-lp@users.noreply.github.com>`.
3. **Директивы закрытия задач размещаются только в описании MR:** Ключевые слова трекера (`Closes #<iid>`) указываются исключительно в описании merge request на `origin`, но не в сообщениях коммитов Git. Заголовки и тела коммитов оформляются на английском языке по Conventional Commits 1.0.0 без внутренних номеров задач и служебных меток.

## 2. Машинные проверки в `cmd/repoquality`

Инструмент `cmd/repoquality` выполняет три безусловные проверки истории и содержимого на каждом прогоне CI, а также явную проверку равенства ссылок при предрелизной и пострелизной сверке зеркал:

| Правило | Режим запуска | Область проверки | Проверяемый инвариант |
|---|---|---|---|
| `linear-git-history` | Всегда включено | `e2292a4267899017e2678b91e155d821f3022522..HEAD` (либо `..<PR_HEAD_SHA>` на синтетических merge-коммитах `pull_request` в GitHub) | Завершается fail-closed при неполном клоне (`fetch-depth` должен быть `0`), отсутствии или непринадлежности базового коммита истории `HEAD`, а также при наличии более одного родителя у любого коммита (`0` новых merge-коммитов после `e2292a4`). |
| `no-internal-commit-metadata` | Всегда включено | `e2292a4267899017e2678b91e155d821f3022522..HEAD` (либо `..<PR_HEAD_SHA>`) | Отвергает внутренние ссылки трекера (`Closes #N`, `Fixes #N`, `Related to #N`) и служебные метки (`workflow::`, `agent::`, `priority::`, `component::`, `type::`, `project::`) в телах коммитов. |
| `no-private-leak` | Всегда включено | Отслеживаемые файлы, тело PR, `HEAD` и теги | Отвергает `.gitlab-ci.yml`, приватные домены, устаревшие идентификаторы, тестовые адреса вне RFC 5737/3849/5398 и трейлеры генераторов. |
| `mirror-ref-parity` | Явно через `--require-equal-refs` | Пары ссылок `<refA>,<refB>`, разделённые `;` | Подтверждает при предрелизной и пострелизной сверке, что зеркалируемые ветки и теги указывают на один и тот же 40-символьный SHA коммита. |

Контейнерная проверка синхронности зеркал после отправки `main`:

```bash
git fetch origin main --tags
git fetch github main --tags
podman run --rm --memory=2g --cpus=2 --pids-limit=256 \
  -v "$(pwd):/workspace" -w /workspace \
  localhost/georoute-dev:go1.27.5-trixie \
  go run ./cmd/repoquality --require-equal-refs=origin/main,github/main
```

## 3. Удержание Release Please PR в `Draft` и обязательные проверки

Защита ветки `main` на `github.com/ioplane/georoute` требует `requiresLinearHistory: true` и успешного завершения двух обязательных проверок из [../../.github/workflows/ci.yml](../../.github/workflows/ci.yml):

- `Lint, Policy, Vuln & Race Tests`
- `GoReleaser Configuration Check`

Обе обязательные проверки выполняются на x86_64. Дополнительное задание `Race Tests & Static Build (arm64)`
запускает `go vet` и тесты с детектором гонок на нативном раннере Blacksmith ARM64, проверяет покрытие
и собирает статический бинарный файл для `linux/arm64`.

При событии `pull_request` конвейер `ci.yml` передаёт `GEOROUTE_PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}` в `cmd/repoquality`, что позволяет проверять интеграционное дерево `refs/pull/<N>/merge` относительно `main` и одновременно гарантировать однородительскую линейность всех коммитов самой ветки PR.

Так как `googleapis/release-please-action` работает со стандартным `GITHUB_TOKEN`, GitHub блокирует каскадный запуск `pull_request` событий от пушей бота, а политика одобрения `first_time_contributors` переводит `pull_request` прогоны от `github-actions[bot]` в состояние `ACTION_REQUIRED`.

Для надёжного удержания релизного PR до завершения квалификации релиза и детерминированного запуска обеих обязательных проверок на его `HEAD`:

1. **Автоматический режим `Draft`:** В [../../release-please-config.json](../../release-please-config.json) задан параметр `"draft-pull-request": true`. Открытый релизный PR удерживается в состоянии `Draft` (`gh pr ready --undo <pr>`) до закрытия финального квалификационного аудита вехи.
2. **Запуск обязательных проверок на `HEAD` релизного PR:** В [../../.github/workflows/ci.yml](../../.github/workflows/ci.yml) включён триггер `workflow_dispatch`. Мейнтейнер запускает обе обязательные проверки напрямую на релизной ветке:

   ```bash
   gh workflow run ci.yml --ref release-please--branches--main
   ```

   Отправка финального коммита синхронизации двуязычного `CHANGELOG` в ветку `release-please--branches--main` от имени `@dantte-lp` также автоматически запускает `pull_request` проверки на интеграционном коммите без блокировки `ACTION_REQUIRED`.

## 4. Единственный издатель артефактов и восстановление после частичного сбоя

### Единственный автоматический издатель и связывание SHA

- [../../.github/workflows/release-please.yml](../../.github/workflows/release-please.yml) является **единственным автоматическим издателем релизов** и разделяет сериализованную группу параллелизма `release-publication` с [../../.github/workflows/release.yml](../../.github/workflows/release.yml).
- Каждый пуш в `main` сначала выполняет задание `verify`, запускающее проверки перед созданием тега (`go mod verify`, `cmd/repoquality`, `cmd/cimetadata verify-pending-release-head`, `actionlint`, `cmd/cimetadata helm-check`, `go vet`, `golangci-lint` `v2.16.0`, `govulncheck`, `go test -race`, `cmd/repoquality -coverage-profile=coverage.out` и `goreleaser check`) и экспортирующее `verified_sha: ${{ github.sha }}`.
- Проверка `verify-pending-release-head` завершается fail-closed, если в истории перед `HEAD` остался неотмеченный тегом релизный коммит или слитый PR с меткой `autorelease: pending` (с полным обходом пагинации GitHub API). Задание `release-please` запрашивает живую вершину удалённой ветки (`git ls-remote --exit-code origin refs/heads/main`) через `cmd/cimetadata verify-main-tip`, запускает `googleapis/release-please-action` с `skip-github-release: true` только при совпадении живой вершины с `verified_sha` (обновляя черновой PR без самостоятельного создания тегов), а затем вызывает `cmd/cimetadata publish-verified-release`, который привязывает `refs/tags/vX.Y.Z` и GitHub Release непосредственно к `verified_sha` (`target_commitish == verified_sha`) с автоматическим откатом тега при ошибке создания релиза.
- Задание `release-please` зависит от `needs: verify`. При слиянии релизного PR (`release_created == 'true'`) задание `goreleaser` переключается на `${{ needs.release-please.outputs.tag_name }}`, проверяет через `cmd/cimetadata verify-release-tag` равенство `HEAD == refs/tags/<tag> == verified_sha` и в изолированном окружении без внешнего кэша компиляции (`GOCACHEPROG=""`, `GOENV="off"`, изолированные каталоги `${{ runner.temp }}`, `cmd/cimetadata clean-buildkitd`) публикует перечисленные ниже архивы и пакеты, `SHA256SUMS`, CycloneDX/SPDX SBOM (Syft) и мультиархитектурные (`linux/amd64`, `linux/arm64`) OCI-образы в `ghcr.io/ioplane/georoute`.

### Файлы выпуска

| ОС | Архитектуры | Файлы |
|---|---|---|
| Linux (`linux`) | `amd64`, `arm64` | `.tar.gz`, `.deb`, `.rpm`, Alpine `.apk`, Arch Linux `.pkg.tar.zst` |
| FreeBSD (`freebsd`) | `amd64`, `arm64` | `.tar.gz`, `.pkg` для `pkg(8)` |
| OpenBSD (`openbsd`), macOS (`darwin`) | `amd64`, `arm64` | `.tar.gz` |

Каждый архив и пакет содержит `georoute.1.gz`. В GitHub Releases также доступны
`SHA256SUMS` и две спецификации состава ПО (SBOM) для каждого архива в форматах CycloneDX и SPDX.

В [конфигурации GoReleaser](../../.goreleaser.yml) только пакеты `.deb` и `.rpm` зависят от systemd. В архивах Linux руководство находится в `usr/share/man/man1/`, в остальных архивах — в `share/man/man1/`. Пакеты FreeBSD устанавливают файлы в `/usr/local`. Проверьте наличие обоих файлов `georoute_<ver>_freebsd_amd64.pkg` и `georoute_<ver>_freebsd_arm64.pkg` в GitHub Release и `SHA256SUMS`.

### Проверка SLSA Build Provenance и подписей Cosign

После публикации оба процесса запускают `actions/attest` для файлов из `dist/SHA256SUMS`
и образов из `dist/digests.txt`. [GoReleaser](https://goreleaser.com/customization/package/docker_digests/)
создаёт второй файл при публикации образов. Для Helm процессы также создают аттестации
для архива `.tgz` и манифеста из `dist/helm-digests.txt`.

Команда `cmd/cimetadata cosign-sign` использует OIDC GitHub Actions без постоянного ключа.
Она подписывает каждый дайджест OCI один раз для каждого репозитория и прикрепляет
подписи файлов контрольных сумм к GitHub Release. При восстановлении процесс собирает
утилиту из того же коммита `main`, что и валидатор.

Скачайте `SHA256SUMS`, `SHA256SUMS.sigstore.json` и все файлы из списка в один каталог.
Замените `2.3.0` на версию релиза. Сначала проверьте подпись списка, затем содержимое файлов.
Проверяйте аттестацию каждого архива, пакета и SBOM по образцу ниже. При ошибке остановите выпуск.

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$' \
  SHA256SUMS
sha256sum -c SHA256SUMS
gh attestation verify georoute_2.3.0_linux_amd64.tar.gz --repo ioplane/georoute
```

Для мультиархитектурного образа замените `<digest>` в обеих командах на одни и те же 64 шестнадцатеричные
цифры дайджеста SHA-256 индекса OCI. Развёртывайте образ по этому дайджесту только после обеих успешных проверок.

```bash
gh attestation verify 'oci://ghcr.io/ioplane/georoute@sha256:<digest>' --repo ioplane/georoute
cosign verify 'ghcr.io/ioplane/georoute@sha256:<digest>' \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$'
```

### Чарт Helm

Если в коммите релиза есть `deploy/helm/georoute/Chart.yaml`, оба процесса выпуска запускают
`cmd/cimetadata helm-publish` после `goreleaser release --clean`.
Для более ранних тегов Release Recovery пропускает установку Helm, проверку и публикацию чарта.
Для тега `vX.Y.Z` команда задаёт `version` и `appVersion` равными `X.Y.Z`.
Она публикует [чарт Kubernetes](helm.md) в `oci://ghcr.io/ioplane/charts/georoute`
и записывает дайджест манифеста OCI в `dist/helm-digests.txt`.

Скачайте `georoute-X.Y.Z.tgz`, `georoute-X.Y.Z.tgz.sha256` и `georoute-X.Y.Z.tgz.sha256.sigstore.json`.
Выполните [проверку Helm](helm.md) для архива и чарта OCI.
При восстановлении команда заменяет файлы по одному. После прерывания повторите `release.yml` для того же тега
и снова проверьте все подписи, контрольные суммы и аттестации.

### FreeBSD и OpenBSD

На FreeBSD и OpenBSD используйте `--target=file` или `--target=gobgp-feed` с `--mode=render`,
`--target=iosxe` в режиме render или apply либо `--target=frr --nft=false` с локальным FRR.
При необходимости задайте пути к файлам через `--frr-conf`, `--vtysh-binary` и `--frr-reload-script`.
Для автономных проверок доступны пары `--verify-manifest` и `--verify-feed`, `--diff-prev` и `--diff-next`.
Только Linux поддерживает nftables (`--nft=true`) и поставляемые юниты systemd.

На FreeBSD проверьте контрольную сумму, замените `<ver>` на версию без `v` и выберите
`amd64` или `arm64`. Установите пакет от имени root.

```text
pkg add georoute_<ver>_freebsd_amd64.pkg
man georoute
```

Пакет FreeBSD содержит пример `/usr/local/etc/georoute/georoute.env.example`. Передайте переменные окружения процессу явно. Создайте `/var/db/georoute` с правами `0700` для учётной записи службы. Выберите один способ запуска. Для периодического обновления через [daemon(8)](https://man.freebsd.org/cgi/man.cgi?query=daemon&sektion=8) выполните команду от имени этой учётной записи.

```bash
daemon -o /var/db/georoute/log /usr/local/bin/georoute --country=UZ --target=file --mode=render --refresh-interval=12h --lock-file=/var/db/georoute/uz.lock --cache-file=/var/db/georoute/uz.json.gz --last-success-file=/var/db/georoute/uz.ok --target-output=/var/db/georoute/uz.txt
```

Для двух однократных запусков в сутки через [cron(8)](https://docs.freebsd.org/en/books/handbook/config/#configtuning-cron) добавьте строку в crontab учётной записи службы.

```text
0 0,12 * * * /usr/local/bin/georoute --country=UZ --target=file --mode=render --lock-file=/var/db/georoute/uz.lock --cache-file=/var/db/georoute/uz.json.gz --last-success-file=/var/db/georoute/uz.ok --target-output=/var/db/georoute/uz.txt
```

### Детерминированное восстановление после частичного сбоя публикации

Конвейер [../../.github/workflows/release.yml](../../.github/workflows/release.yml) (`Release Recovery`) запускается **только** вручную через `workflow_dispatch` (`inputs.tag`) и не срабатывает на `push: tags`. Отправка тегов между зеркалами никогда не вызывает двойной запуск `GoReleaser`.

Параметр `replace_existing_artifacts: true` в [../../.goreleaser.yml](../../.goreleaser.yml) заменяет совпадающие файлы GitHub Release последовательно (удаление и повторная загрузка каждого артефакта), а не единой транзакцией над всем набором файлов; при прерывании восстановления конвейер запускается повторно до полного завершения с обязательной итоговой сверкой комплекта артефактов.

Если `release-please` создал тег `vX.Y.Z`, но задание `goreleaser` прервалось после частичной загрузки:

1. Запустите конвейер восстановления для подтверждённого SemVer-тега:

   ```bash
   gh workflow run release.yml --ref v2.3.0 -f tag=v2.3.0
   ```

   Укажите один и тот же тег в `--ref` и `-f tag`. Параметр `--ref` выбирает файл конвейера и коммит
   для запуска. Сам по себе параметр `tag` не задаёт `github.sha`.
   В аттестации SLSA поле `claims.sha` токена GitHub OIDC указывает на коммит исходного кода.
   Задания `verify` и `publish` останавливаются, если `github.sha` отличается от SHA коммита тега (`resolved_sha`).
   Для старых тегов запускается их версия `release.yml`, в которой этих проверок может не быть.

   В `release.yml` задание `verify` запускает `cmd/cimetadata verify-recovery-tag` из доверенной ветки `main`.
   Оно проверяет, что `inputs.tag` соответствует SemVer 2.0.0, входит в историю `origin/main` и имеет опубликованный GitHub Release.
   Проверка отклоняет старые стабильные теги, которые привели бы к откату `ghcr.io/ioplane/georoute:latest`.
   Задание выполняет все применимые проверки на коммите с полученным SHA.
   Перед `goreleaser release --clean` задание `publish` проверяет, что тег по-прежнему указывает на тот же 40-символьный SHA (`REQUIRE_EXPECTED_SHA=true`).
2. Проверьте полноту опубликованного комплекта артефактов перед закрытием релизного гейта:
   - Проверьте подписи Cosign и аттестации SLSA Build Provenance по инструкции выше. Пропускайте Helm только для тегов без чарта.
   - Скачайте `SHA256SUMS`, восемь архивов `.tar.gz`, восемь пакетов Linux, оба пакета FreeBSD и остальные файлы из `SHA256SUMS` из GitHub Release и выполните `sha256sum -c SHA256SUMS`.
   - Убедитесь, что для каждого архива приложены непустые CycloneDX (`.cdx.json`) и SPDX (`.spdx.json`) SBOM.
   - Откройте проверенный индекс OCI командой `docker buildx imagetools inspect 'ghcr.io/ioplane/georoute@sha256:<digest>'`. Подтвердите дайджесты для `linux/amd64` и `linux/arm64`.
3. Синхронизируйте ветку `main` и тег `vX.Y.Z` обратно в `origin` и проверьте совпадение SHA ветки и тега в закреплённом контейнере:

   ```bash
   git fetch github main refs/tags/v2.3.0:refs/remotes/github/tags/v2.3.0
   git push origin github/main:refs/heads/main refs/remotes/github/tags/v2.3.0:refs/tags/v2.3.0
   git fetch origin main refs/tags/v2.3.0:refs/remotes/origin/tags/v2.3.0
   git tag -f v2.3.0 refs/remotes/github/tags/v2.3.0
   podman run --rm --memory=2g --cpus=2 --pids-limit=256 \
     -v "$(pwd):/workspace" -w /workspace \
     localhost/georoute-dev:go1.27.5-trixie \
     go run ./cmd/repoquality --require-equal-refs="origin/main,github/main;refs/remotes/origin/tags/v2.3.0,refs/remotes/github/tags/v2.3.0;refs/tags/v2.3.0,refs/remotes/github/tags/v2.3.0"
   ```

## 5. Финальная очистка CHANGELOG на месте перед слиянием релиза

Релизный PR от `Release Please` никогда не закрывается и не пересоздаётся ради косметических правок. После того как последний инженерный коммит вехи влит в `main` и `Release Please` выполнил финальное автоматическое обновление ветки `release-please--branches--main`:

1. Получите и переключитесь локально на ветку `release-please--branches--main`.
2. Удалите смысловые дубли в `CHANGELOG.md` и синхронизируйте русскую версию `CHANGELOG.ru.md` с точным соответствием секций 1:1.
3. Запустите `make podman-ci` в закреплённом контейнерном образе для проверки `cmd/repoquality` (`bilingual-doc-parity`, `no-broken-doc-link`, `no-private-leak`).
4. Зафиксируйте и отправьте коммит очистки в `release-please--branches--main` под `46395539+dantte-lp@users.noreply.github.com`, при необходимости обновите описание PR на месте (`gh pr edit 44 --body-file ...`), дождитесь статуса `SUCCESS` обеих обязательных проверок (`Lint, Policy, Vuln & Race Tests` и `GoReleaser Configuration Check`), выведите PR из черновика (`gh pr ready 44`), выполните линейное слияние в `main` и синхронизируйте `main` + `vX.Y.Z` обратно в `origin`.
