---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "howto"
template: "templates/howto.md"
---

# Протокол двуххостового зеркалирования и выпуска релизов

Руководство предназначено для сопровождающих, которые выпускают релизы `georoute`. Оно определяет, как поддерживать одну линейную историю Git на двух хостах, проверить релизный pull request и опубликовать релиз. В итоге оба хоста содержат одинаковые коммит и тег, а пользователи могут проверить каждый файл.

Основной репозиторий планирования называется `origin`. Публичный репозиторий распространения называется `github` (`https://github.com/ioplane/georoute`). Каждый релиз содержит контрольные суммы SHA-256 и SBOM в форматах CycloneDX и SPDX. Для каждого тега работает только один издатель.

## Архитектура и поток выпуска

Схема цепочки поставки показывает, как из одного коммита получаются подписанные и аттестованные файлы.

![Цепочка поставки релиза georoute от merge request до подписанных артефактов](../assets/release-supply-chain.svg)

Блок-схема показывает проверки сопровождающего и путь восстановления.

```mermaid
flowchart LR
    Topic["Тематическая ветка"] -->|"Проверка в контейнере"| FFMerge["Слияние fast-forward в origin"]
    FFMerge -->|"Отправка"| Mirror["GitHub main с линейной историей"]
    Mirror --> VerifyMain["Проверки перед тегом, прежних релизов и вершины ветки"]
    VerifyMain --> RP["PR Release Please в состоянии Draft"]
    RP -->|"Ручной запуск CI"| PRChecks["Две обязательные проверки"]
    PRChecks -->|"Очистка CHANGELOG, Ready, слияние"| Tag["Тег и GitHub Release с одним SHA"]
    Tag --> GoReleaser["GoReleaser: архивы, пакеты, SHA256SUMS, SBOM, образы OCI"]
    GoReleaser --> Helm["Публикация чарта Helm"]
    Helm --> Attest["SLSA Build Provenance"]
    Attest --> Sign["Подписи Cosign"]
    GoReleaser -.->|"Частичный сбой"| Recovery["Ручное восстановление и сверка файлов"]
```

## Предварительные условия

- Право отправки в `origin` и `github` и активная сессия `gh`.
- Закреплённый образ разработки `localhost/georoute-dev:go1.27.5-trixie`.
- `cosign`, `sha256sum` и `docker buildx` для проверки опубликованных файлов.

## 1. Линейное слияние и привязка личности автора

1. **Согласованность fast-forward слияний:** В основном проекте планирования (`origin`) включены `merge_method=ff` и `autoclose_referenced_issues=true`.
   - CI выполняется на раннерах GitHub Actions Blacksmith, а репозиторий не отслеживает `.gitlab-ci.yml`. Поэтому параметр `only_allow_merge_if_pipeline_succeeds` на `origin` имеет значение `false`.
   - Каждая тематическая ветка (`<type>/<slug>`) обязана пройти `make podman-ci` до слияния fast-forward. Запускайте эту цель на хосте. Она запускает закреплённый контейнер и выполняет в нём `make ci`.
   - Коммит после слияния обязан пройти CI в GitHub Actions сразу после зеркалирования (`git push github main`).
2. **Привязка учётной записи автора:** Перед каждым коммитом и отправкой проверьте почту автора Git и активную сессию GitHub CLI. Один и тот же линейный SHA должен привязываться к `@dantte-lp` на обоих хостах:

   ```bash
   git config --show-origin --show-scope --get user.email
   gh auth status --hostname github.com
   ```

   Для коммитов используется `Pavel Lavrukhin <46395539+dantte-lp@users.noreply.github.com>`.
3. **Директивы закрытия задач размещаются только в описании MR:** Указывайте ключевые слова трекера (`Closes #<iid>`) в описании merge request на `origin`. Никогда не указывайте их в сообщениях коммитов Git. Заголовки и тела коммитов следуют Conventional Commits 1.0.0 на английском языке. История на `github` не содержит внутренних номеров задач и служебных меток.

## 2. Машинные проверки в `cmd/repoquality`

`cmd/repoquality` выполняет три безусловные проверки истории и содержимого на каждом прогоне CI. Четвёртая, явная проверка сверяет ссылки на обоих хостах до и после релиза:

| Правило | Режим запуска | Область проверки | Проверяемый инвариант |
|---|---|---|---|
| `linear-git-history` | Всегда включено | `e2292a4267899017e2678b91e155d821f3022522..HEAD` (либо `..<PR_HEAD_SHA>` на синтетических merge-коммитах `pull_request` в GitHub) | Завершается fail-closed при неполном клоне (`fetch-depth` должен быть `0`), отсутствии или непринадлежности базового коммита истории `HEAD`, а также при наличии более одного родителя у любого коммита (`0` новых merge-коммитов после `e2292a4`). |
| `no-internal-commit-metadata` | Всегда включено | `e2292a4267899017e2678b91e155d821f3022522..HEAD` (либо `..<PR_HEAD_SHA>`) | Отвергает внутренние ссылки трекера (`Closes #N`, `Fixes #N`, `Related to #N`) и служебные метки (`workflow::`, `agent::`, `priority::`, `component::`, `type::`, `project::`) в телах коммитов. |
| `no-private-leak` | Всегда включено | Отслеживаемые файлы, тело PR, `HEAD` и теги | Отвергает `.gitlab-ci.yml`, приватные домены, устаревшие идентификаторы, тестовые адреса вне RFC 5737/3849/5398 и трейлеры генераторов. |
| `mirror-ref-parity` | Явно через `--require-equal-refs` | Пары ссылок `<refA>,<refB>`, разделённые `;` | Подтверждает при предрелизной и пострелизной сверке, что зеркалируемые ветки и теги указывают на один и тот же 40-символьный SHA коммита. |

После отправки `main` проверьте синхронность зеркал в закреплённом контейнере разработки:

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

При событии `pull_request` конвейер `ci.yml` передаёт `GEOROUTE_PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}` в `cmd/repoquality`. Проверка сверяет синтетическое дерево `refs/pull/<N>/merge` с `main`. При этом она требует линейности с одним родителем для каждого коммита ветки PR.

Релизному PR нужен ручной запуск CI по двум причинам:

- `googleapis/release-please-action` использует `GITHUB_TOKEN` репозитория. GitHub не запускает каскадные события `pull_request` для коммитов бота.
- Правила одобрения `first_time_contributors` для форков и ботов переводят прогоны `pull_request` от `github-actions[bot]` в состояние `ACTION_REQUIRED`.

Удерживайте релизный PR во время разработки и запускайте обе обязательные проверки на его `HEAD`:

1. **Автоматический режим `Draft`:** В [../../release-please-config.json](../../release-please-config.json) задан параметр `"draft-pull-request": true`. Открытый релизный PR удерживается в состоянии `Draft` (`gh pr ready --undo <pr>`) до закрытия финального квалификационного аудита вехи.
2. **Запуск обязательных проверок на `HEAD` релизного PR:** В [../../.github/workflows/ci.yml](../../.github/workflows/ci.yml) включён триггер `workflow_dispatch`. От имени сопровождающего запустите обе обязательные проверки на релизной ветке:

   ```bash
   gh workflow run ci.yml --ref release-please--branches--main
   ```

   Отправка финального коммита синхронизации двуязычного `CHANGELOG` в ветку `release-please--branches--main` от имени `@dantte-lp` также автоматически запускает `pull_request` проверки на интеграционном коммите без блокировки `ACTION_REQUIRED`.

## 4. Единственный издатель артефактов и восстановление после частичного сбоя

### Единственный автоматический издатель и связывание SHA

- [../../.github/workflows/release-please.yml](../../.github/workflows/release-please.yml) является **единственным автоматическим издателем релизов** и разделяет сериализованную группу параллелизма `release-publication` с [../../.github/workflows/release.yml](../../.github/workflows/release.yml).
- Каждая отправка в `main` сначала запускает задание `verify`. Оно экспортирует `verified_sha: ${{ github.sha }}` и выполняет эти проверки перед созданием тега:
  - `go mod verify`, `go vet`, `golangci-lint` `v2.16.0` и `govulncheck`
  - `cmd/repoquality`, `go test -race` и `cmd/repoquality -coverage-profile=coverage.out`
  - `cmd/cimetadata verify-pending-release-head` и `cmd/cimetadata helm-check`
  - `actionlint` и `goreleaser check`
- `verify-pending-release-head` завершается fail-closed, если перед `HEAD` остался релизный коммит без тега или слитый PR с меткой `autorelease: pending`. Проверка читает все страницы ответов GitHub API.
- Задание `release-please` зависит от `needs: verify` и выполняет эти шаги:
  1. `cmd/cimetadata verify-main-tip` запрашивает текущую вершину удалённой ветки (`git ls-remote --exit-code origin refs/heads/main`).
  2. `googleapis/release-please-action` запускается с `skip-github-release: true` только при совпадении вершины с `verified_sha`. `Release Please` обновляет черновой PR и никогда не создаёт теги.
  3. `cmd/cimetadata publish-verified-release` привязывает `refs/tags/vX.Y.Z` и GitHub Release непосредственно к `verified_sha` (`target_commitish == verified_sha`). При ошибке создания релиза команда откатывает тег.
- После слияния PR от Release Please (`release_created == 'true'`) задание `goreleaser` публикует релиз:
  1. Задание переключается на `${{ needs.release-please.outputs.tag_name }}`.
  2. `cmd/cimetadata verify-release-tag` подтверждает равенство `HEAD == refs/tags/<tag> == verified_sha`.
  3. Сборка выполняется без внешнего кэша (`GOCACHEPROG=""`, `GOENV="off"`, изолированные каталоги `${{ runner.temp }}`, `cmd/cimetadata clean-buildkitd`).
  4. Задание публикует перечисленные ниже архивы и пакеты, `SHA256SUMS` и SBOM CycloneDX/SPDX (Syft). Оно отправляет мультиархитектурные (`linux/amd64`, `linux/arm64`) образы OCI в `ghcr.io/ioplane/georoute`.

### Файлы выпуска

| Программа | ОС | Архитектуры | Файлы |
|---|---|---|---|
| `georoute` | Linux (`linux`) | `amd64`, `arm64` | `.tar.gz`, `.deb`, `.rpm`, Alpine `.apk`, Arch Linux `.pkg.tar.zst` |
| `georoute` | FreeBSD (`freebsd`) | `amd64`, `arm64` | `.tar.gz`, `.pkg` для `pkg(8)` |
| `georoute` | OpenBSD (`openbsd`), macOS (`darwin`) | `amd64`, `arm64` | `.tar.gz` |
| `grctl` | Linux (`linux`) | `amd64`, `arm64` | `.tar.gz`, `.deb`, `.rpm`, Alpine `.apk`, Arch Linux `.pkg.tar.zst` |
| `grctl` | FreeBSD (`freebsd`) | `amd64`, `arm64` | `.tar.gz`, `.pkg` для `pkg(8)` |
| `grctl` | OpenBSD (`openbsd`), macOS (`darwin`) | `amd64`, `arm64` | `.tar.gz` |
| `grctl` | Windows (`windows`) | `amd64`, `arm64` | `.zip` |

Выпуски после `v2.3.0` содержат `grctl`. Каждый архив и пакет содержит страницу руководства своей программы, `georoute.1.gz` или `grctl.1.gz`.
В GitHub Releases также доступны `SHA256SUMS` и две спецификации состава ПО (SBOM) для каждого архива в форматах CycloneDX и SPDX.

В [конфигурации GoReleaser](../../.goreleaser.yml) только пакеты `.deb` и `.rpm` программы `georoute` зависят от systemd. В архивах `georoute` для Linux руководство находится в `usr/share/man/man1/`. Во всех остальных архивах, включая каждый архив `grctl`, оно находится в `share/man/man1/`. Пакеты FreeBSD устанавливают файлы в `/usr/local`.

Проверьте наличие этих пакетов FreeBSD в GitHub Release и `SHA256SUMS`. Файлы `grctl` относятся только к выпускам после `v2.3.0`.

```text
georoute_<ver>_freebsd_amd64.pkg
georoute_<ver>_freebsd_arm64.pkg
grctl_<ver>_freebsd_amd64.pkg
grctl_<ver>_freebsd_arm64.pkg
```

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

Ожидаемый результат: каждая команда завершается с кодом `0`. Проверка контрольных сумм выводит строку `OK` для каждого файла:

```text
georoute_2.3.0_linux_amd64.tar.gz: OK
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

Пакет `georoute` для FreeBSD содержит пример `/usr/local/etc/georoute/georoute.env.example`. Передайте переменные окружения процессу явно. Создайте `/var/db/georoute` с правами `0700` для учётной записи службы. Выберите один способ запуска. Для периодического обновления через [daemon(8)](https://man.freebsd.org/cgi/man.cgi?query=daemon&sektion=8) выполните команду от имени этой учётной записи.

```bash
daemon -o /var/db/georoute/log /usr/local/bin/georoute --country=UZ --target=file --mode=render --refresh-interval=12h --lock-file=/var/db/georoute/uz.lock --cache-file=/var/db/georoute/uz.json.gz --last-success-file=/var/db/georoute/uz.ok --target-output=/var/db/georoute/uz.txt
```

Для двух однократных запусков в сутки через [cron(8)](https://docs.freebsd.org/en/books/handbook/config/#configtuning-cron) добавьте строку в crontab учётной записи службы.

```text
0 0,12 * * * /usr/local/bin/georoute --country=UZ --target=file --mode=render --lock-file=/var/db/georoute/uz.lock --cache-file=/var/db/georoute/uz.json.gz --last-success-file=/var/db/georoute/uz.ok --target-output=/var/db/georoute/uz.txt
```

### Детерминированное восстановление после частичного сбоя публикации

Конвейер [../../.github/workflows/release.yml](../../.github/workflows/release.yml) (`Release Recovery`) запускается **только** вручную через `workflow_dispatch` (`inputs.tag`) и не срабатывает на `push: tags`. Отправка тегов между зеркалами никогда не вызывает двойной запуск `GoReleaser`.

Параметр `replace_existing_artifacts: true` в [../../.goreleaser.yml](../../.goreleaser.yml) заменяет совпадающие файлы GitHub Release по одному (удаление и повторная загрузка каждого файла). Единой транзакции для всех файлов нет. Если восстановление прервалось, запускайте его снова до полного завершения. Сверьте комплект файлов до объявления релиза.

Если `release-please` создал тег `vX.Y.Z`, но задание `goreleaser` прервалось после частичной загрузки:

1. Запустите конвейер восстановления для подтверждённого SemVer-тега:

   ```bash
   gh workflow run release.yml --ref v2.3.0 -f tag=v2.3.0
   ```

   Укажите один и тот же тег в `--ref` и `-f tag`. Параметр `--ref` выбирает файл конвейера и коммит
   для запуска. Сам по себе параметр `tag` не задаёт `github.sha`.
   В аттестации SLSA поле `claims.sha` токена GitHub OIDC указывает на коммит исходного кода.
   Конвейер передаёт `github.sha` в `WORKFLOW_SHA` и задаёт `REQUIRE_WORKFLOW_SHA_MATCH=true`.
   Задания `verify` и `publish` останавливаются, если `github.sha` отличается от SHA коммита тега (`resolved_sha`).
   Для старых тегов запускается их версия `release.yml`, в которой этих проверок может не быть.

   В `release.yml` задание `verify` запускает `cmd/cimetadata verify-recovery-tag` из доверенной ветки `main`.
   Оно проверяет, что `inputs.tag` соответствует SemVer 2.0.0, входит в историю `origin/main` и имеет опубликованный GitHub Release.
   Проверка отклоняет старые стабильные теги, которые привели бы к откату `ghcr.io/ioplane/georoute:latest`.
   Задание выполняет все применимые проверки на коммите с полученным SHA.
   Перед `goreleaser release --clean` задание `publish` проверяет, что тег по-прежнему указывает на тот же 40-символьный SHA (`REQUIRE_EXPECTED_SHA=true`).
2. Проверьте полноту опубликованного комплекта артефактов перед закрытием релизного гейта:
   - Проверьте подписи Cosign и аттестации SLSA Build Provenance по инструкции выше. Пропускайте Helm только для тегов без чарта.
   - Скачайте из GitHub Release файл `SHA256SUMS` и все перечисленные в нём файлы. Выполните `sha256sum -c SHA256SUMS`.
   - Проверьте наличие файлов `georoute`: восемь архивов `.tar.gz`, восемь пакетов Linux и два пакета FreeBSD.
   - Для выпусков после `v2.3.0` проверьте наличие файлов `grctl`: восемь архивов `.tar.gz`, два архива `.zip`, восемь пакетов Linux и два пакета FreeBSD.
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

Никогда не закрывайте и не пересоздавайте релизный PR ради косметических правок. Дождитесь, пока последний инженерный коммит вехи попадёт в `main`. `Release Please` также должен завершить последнее автоматическое обновление ветки `release-please--branches--main`. Затем очистите список изменений:

1. Получите и переключитесь локально на ветку `release-please--branches--main`.
2. Удалите смысловые дубли в `CHANGELOG.md` и синхронизируйте русскую версию `CHANGELOG.ru.md` с точным соответствием секций 1:1.
3. Запустите `make podman-ci` на хосте. Цель запускает закреплённый контейнер и выполняет в нём `make ci`, включая `cmd/repoquality` (`bilingual-doc-parity`, `no-broken-doc-link`, `no-private-leak`).
4. Зафиксируйте и отправьте коммит очистки в `release-please--branches--main` под `46395539+dantte-lp@users.noreply.github.com`.
5. Если в созданной сводке остались дубли, обновите описание PR на месте (`gh pr edit 44 --body-file ...`).
6. Дождитесь статуса `SUCCESS` обеих обязательных проверок (`Lint, Policy, Vuln & Race Tests` и `GoReleaser Configuration Check`).
7. Выведите PR из черновика (`gh pr ready 44`) и выполните линейное слияние в `main`.
8. Синхронизируйте `main` и `vX.Y.Z` обратно в `origin`.
