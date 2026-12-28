<div align="center">
  <img src="docs/assets/logo.png" alt="GeoRoute mascot logo" width="220" />
  <h1>GeoRoute</h1>
  <p><strong>Контроллер страновых BGP-анонсов, policy routing на базе nftables и генератор верифицированных префиксных фидов на Go</strong></p>
  <p><em>GeoRoute — часть экосистемы <strong>ioplane</strong>.</em></p>
  <p>
    <a href="https://github.com/ioplane/georoute/actions/workflows/ci.yml"><img src="https://github.com/ioplane/georoute/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/ioplane/georoute/actions/workflows/codeql.yml"><img src="https://github.com/ioplane/georoute/actions/workflows/codeql.yml/badge.svg" alt="CodeQL" /></a>
    <a href="https://github.com/ioplane/georoute/releases/latest"><img src="https://img.shields.io/github/v/release/ioplane/georoute" alt="Latest Release" /></a>
    <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.27.5-00ADD8?logo=go" alt="Go 1.27.5" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License" /></a>
  </p>
  <p>
    <a href="README.md">English</a> · <a href="README.ru.md">Русский</a> · <a href="docs/ru/index.md">Документация</a> · <a href="CHANGELOG.ru.md">Изменения</a>
  </p>
</div>

---

`georoute` предназначен для операторов выходных узлов с разделением трафика по странам. Он синхронизирует плоскость управления BGP и плоскость данных Linux `nftables` без засорения основной таблицы маршрутизации ядра (FIB).

GeoRoute читает один фид RIPE Stat или IP intelligence (TLS 1.3) либо объединяет несколько источников. Он строит минимальное покрытие CIDR и применяет изменения fail-closed к одной цели. Доступные цели: локальные FRR + `nftables`, фид GoBGP, профиль split-tunnel для `ocserv`, маршрутизатор Cisco IOS XE и текстовый список CIDR.

Необязательный control plane API и отдельный интерфейс командной строки (CLI) `grctl` дают операторам аутентифицированный доступ к демону.

## Ключевые возможности

- **Движок приоритетов для нескольких источников:** ранжирует источники точным 128-битным sweep-line и делит политики по типу провайдера (`201` ISP, `202` облака/хостинг, `203` CDN, `block` VPN/прокси).
  - Открытые базы: 5 реестров RIR, RFC 8805 geofeed, DB-IP Lite, IPLocate CC BY 4.0, дампы RouteViews/RIPE RIS MRT RIB через BGPKIT Broker, `bgp.tools` и RFC 6811 RPKI VRP.
  - Провайдеры с API-ключами: базы IPinfo Lite/Core/Plus и REST API `/AS{asn}` и `/batch`, ежедневные выгрузки IPLocate, IP2Location/IP2Proxy Lite.
- **Разделение control plane и data plane:** анонсирует префиксы страны через FRR BGP (`network <cidr> route-map MARK-<CC>-EXIT`). GeoRoute направляет трафик за O(log n) через interval-сеты `nftables` (`inet pbr <cc>_v4`, `<cc>_v6`) и `fwmark` policy routing.
- **Безопасный порядок транзакций:** проверяет кандидата FRR (`vtysh -C`) до изменения `nftables` и атомарно обновляет `nft -f -` до анонса BGP. Файл `.georoute-frr.lock` упорядочивает экземпляры стран (`georoute@ru`, `georoute@uz`). GeoRoute также поддерживает инкрементальные дельты `vtysh -f`.
- **Fail-closed защита входных данных:** отклоняет пустые фиды, маршруты по умолчанию `/0`, неканонические маски, символические ссылки (`O_NOFOLLOW`) и слишком большие потоки. При временных сбоях (`5xx`, `408`, `429`) использует gzip-кэш с проверкой CRC32.
- **Пять целей:** `--target` выбирает один результат для каждого запуска.
  - `frr` обновляет локальные FRR BGP и `nftables`.
  - `gobgp-feed` создаёт JSON-фид Schema v1 или фид Schema v2 с группами политик в JSON или NDJSON.
  - `ocserv` создаёт профиль маршрутов split-tunnel для одной группы доступа.
  - `iosxe` создаёт кандидатов prefix-list и route-map для Cisco IOS XE и применяет их по SSH с проверкой `known_hosts`.
  - `file` создаёт текстовый список CIDR.
- **Circuit breaker:** необязательный флаг `--circuit-breaker` защищает все пять целей. Он блокирует обновление, если новое покрытие слишком отличается от последнего зафиксированного.
- **Подписанные артефакты:** GeoRoute может подписывать фиды GoBGP и профили `ocserv` манифестами RFC 8785 JCS + HKDF-SHA-256. Он также вычисляет точную разность наборов CIDR (`--max-drop-ratio`).
- **Control plane API:** даёт удалённый доступ к демону через один контракт Protobuf и его документ OpenAPI 3.2.1. По умолчанию все серверы API отключены.
  - Транспорты: gRPC поверх TLS 1.3, HTTPS REST поверх TLS 1.3 и gRPC через локальный Unix domain socket (UDS). Сервер UDS проверяет peer credentials и требует Linux или macOS. События передаёт только gRPC.
  - Аутентификация: операторы подписывают каждый запрос ключом OpenSSH Ed25519. Автоматизация использует HKDF-HMAC-SHA-256.
  - Авторизация: управление доступом на основе ролей (RBAC) определяет пять ролей. Разделение обязанностей (SoD) требует, чтобы второй principal одобрил override для circuit breaker или новый ключ.
  - Безопасность запросов: сервер отклоняет повторный nonce. Область идемпотентности мутаций — `(principal, audience, operation, idempotency_key)`. Сервер хранит завершённую запись не менее 24 часов и возвращает сохранённый ответ на идентичный повтор. Журнал аудита с записью только в конец фиксирует мутации и отказы.
- **Операторский CLI `grctl`:** отдельный бинарный файл, который вызывает control plane API через gRPC, HTTPS или UDS. Он также проверяет манифесты и сравнивает списки CIDR без сети.
- **Наблюдаемость:** HTTP-сервер по умолчанию отключён и требует режима демона. Чтобы включить его, укажите `--refresh-interval=12h --http-addr=127.0.0.1:9090`. Необязательный флаг `--enable-pprof` требует адреса loopback.
  - Пробы: `/live` и `/ready`.
  - Метрики: `/metrics` отдаёт текст Prometheus или OpenMetrics 1.0. Exemplar OpenMetrics содержит `trace_id` и `span_id`.
  - Журналы: записи JSON и текста содержат `run_id` каждого цикла. GeoRoute маскирует секреты.
  - OpenTelemetry Protocol (OTLP): необязательный флаг `--otlp-endpoint` включает экспорт трассировок, метрик и журналов через OTLP/gRPC или OTLP/HTTP. Экспорт охватывает однократные и периодические циклы маршрутизации. Офлайн-проверка манифеста, сравнение CIDR и восстановление ключей администраторов завершаются до запуска OTLP. Размер очередей ограничен. Экспорт работает по принципу fail-open: сбой коллектора не меняет результат маршрутизации.

## Схема работы

Одно проверенное покрытие префиксов поступает в одну цель за запуск: `frr` (по умолчанию), `gobgp-feed`, `ocserv`, `iosxe` или `file`. Для цели `frr` GeoRoute обновляет `nftables` до BGP. В режиме демона `grctl` может начать запуск через control plane API.

![Архитектура control plane и data plane в georoute](docs/assets/architecture-control-data-plane.svg)

```mermaid
flowchart LR
    Grctl["grctl или автоматизация"] -->|"gRPC, HTTPS или UDS"| Api["Control plane API"]
    Api -->|"Начинает запуск"| Cycle
    subgraph Cycle["Цикл GeoRoute"]
        Sources["Источники префиксов"] --> Cover["Проверенное минимальное покрытие"]
        Cover --> Breaker["Необязательный circuit breaker"]
        Breaker --> Target{"Какая цель?"}
    end
    Target -->|"frr"| Nft["Наборы nftables"]
    Nft --> Bgp["FRR BGP"]
    Target -->|"gobgp-feed"| Feed["Фид GoBGP, Schema v1 или v2"]
    Target -->|"ocserv"| Profile["Профиль split-tunnel для ocserv"]
    Target -->|"iosxe"| Router["Cisco IOS XE"]
    Target -->|"file"| File["Файл CIDR"]
    Cycle -.-> Signals["Пробы, метрики, журналы и необязательный OTLP"]
```

[Обзор архитектуры](docs/ru/architecture/overview.md) описывает порядок обновления. [Справочник control plane API](docs/ru/specs/control-plane-api.md) описывает границы доверия.

## Установка

### Архивы, пакеты и OCI-образы

[Скачать файлы выпуска](https://github.com/ioplane/georoute/releases/latest)

| Программа | ОС | Архитектуры | Файлы |
|---|---|---|---|
| `georoute` | Linux (`linux`) | `amd64`, `arm64` | `.tar.gz`, `.deb`, `.rpm`, Alpine `.apk`, Arch Linux `.pkg.tar.zst` |
| `georoute` | FreeBSD (`freebsd`) | `amd64`, `arm64` | `.tar.gz`, `.pkg` для `pkg(8)` |
| `georoute` | OpenBSD (`openbsd`), macOS (`darwin`) | `amd64`, `arm64` | `.tar.gz` |
| `georoute` | Контейнеры Linux и Kubernetes | `amd64`, `arm64` | OCI-образ, [чарт Helm](docs/ru/helm.md) |
| `grctl` | Linux (`linux`) | `amd64`, `arm64` | `.tar.gz`, `.deb`, `.rpm`, Alpine `.apk`, Arch Linux `.pkg.tar.zst` |
| `grctl` | FreeBSD (`freebsd`) | `amd64`, `arm64` | `.tar.gz`, `.pkg` для `pkg(8)` |
| `grctl` | OpenBSD (`openbsd`), macOS (`darwin`) | `amd64`, `arm64` | `.tar.gz` |
| `grctl` | Windows (`windows`) | `amd64`, `arm64` | `.zip` |

Выпуски после `v2.3.0` содержат `grctl`. Каждый архив и пакет содержит страницу руководства своей программы, `georoute.1.gz` или `grctl.1.gz`.
В GitHub Releases также доступны `SHA256SUMS` и две спецификации состава ПО (SBOM) для каждого архива в форматах CycloneDX и SPDX.
Подпись Cosign для `SHA256SUMS` и аттестации SLSA Build Provenance охватывают файлы обеих программ.

Скачайте мультиархитектурный OCI-образ `georoute` для `linux/amd64` и `linux/arm64`.

```bash
docker pull ghcr.io/ioplane/georoute:latest
```

### Проверка релиза перед установкой

Скачайте `SHA256SUMS`, `SHA256SUMS.sigstore.json` и все файлы из списка для выбранной версии.
В примере используется `v2.3.0`. Проверьте подпись Cosign с OIDC GitHub Actions, затем контрольные суммы
и аттестацию SLSA Build Provenance для нужного архива. При любой ошибке остановите установку.

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$' \
  SHA256SUMS
sha256sum -c SHA256SUMS
gh attestation verify georoute_2.3.0_linux_amd64.tar.gz --repo ioplane/georoute
```

Для образа OCI проверьте дайджест до развёртывания.

```bash
gh attestation verify oci://ghcr.io/ioplane/georoute:v2.3.0 --repo ioplane/georoute
cosign verify ghcr.io/ioplane/georoute:v2.3.0 \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$'
```

См. [проверку пакетов и SBOM](docs/ru/releasing.md) и [проверку чарта Helm](docs/ru/helm.md).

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

Примеры запуска через `daemon(8)` или `cron(8)` см. в [руководстве по выпуску](docs/ru/releasing.md).

### Сборка из исходного кода

```bash
make build
sudo make install
sudo make install-systemd INSTANCE=ru
```

## Быстрый старт

1. **Проверочный прогон без записи на диск (`--dry-run`):**

   ```bash
   georoute --country=UZ --dry-run
   ```

2. **Периодическая синхронизация через шаблон systemd** (`/etc/georoute/ru.env` достаточно одной строки `GEOROUTE_COUNTRY=RU`):

   ```bash
   sudo install -d -m 0750 /etc/georoute
   sudo cp deploy/systemd/georoute.env.example /etc/georoute/ru.env
   sudo systemctl enable --now georoute@ru.timer
   ```

3. **Генерация и подпись фида GoBGP** с вычитанием защищённых префиксов:

   ```bash
   georoute \
     --country=UZ \
     --target=gobgp-feed \
     --mode=render \
     --gobgp-community=64496:201,64496:202 \
     --gobgp-local-pref=200 \
     --gobgp-next-hop=192.0.2.1 \
     --gobgp-exclude-file=/etc/georoute/protected.txt \
     --target-output=/var/lib/georoute/uz-feed.json \
     --manifest-out=/var/lib/georoute/uz-feed.manifest \
     --manifest-key-file=/etc/georoute/manifest.key
   ```

4. **Проверка подписи фида и контроль доли удаляемых адресов:**

   ```bash
   georoute --verify-manifest=/var/lib/georoute/uz-feed.manifest --verify-feed=/var/lib/georoute/uz-feed.json --manifest-key-file=/etc/georoute/manifest.key
   georoute --diff-prev=prev-v4.txt --diff-next=next-v4.txt --max-drop-ratio=1/10
   ```

5. **Генерация кандидата Cisco IOS XE:**

   ```bash
   georoute \
     --country=RU \
     --target=iosxe \
     --mode=render \
     --iosxe-replace-prefix-list \
     --iosxe-route-map=RM-RU-GEOROUTE-OUT \
     --iosxe-route-map-seq=20 \
     --iosxe-static-next-hop=192.0.2.1 \
     --iosxe-bgp-as=65536 \
     --target-output=iosxe-ru.cfg
   ```

## Проверка качества в контейнере

Одна команда запускает все проверки в Podman или Docker: форматирование, статический анализ (`golangci-lint` v2.16.0 на максимальном профиле), политики репозитория (`cmd/repoquality`), поиск уязвимостей (`govulncheck`) и тесты с `-race` и `goleak`.

```bash
make podman-ci
```

## Документация

| Раздел | Русский | English |
|---|---|---|
| Карта документации | [docs/ru/index.md](docs/ru/index.md) | [docs/en/index.md](docs/en/index.md) |
| Архитектура и порядок обновления | [docs/ru/architecture/overview.md](docs/ru/architecture/overview.md) | [docs/en/architecture/overview.md](docs/en/architecture/overview.md) |
| Потоковое слияние источников | [docs/ru/architecture.md](docs/ru/architecture.md) | [docs/en/architecture.md](docs/en/architecture.md) |
| Модель угроз безопасности | [docs/ru/security/threat-model.md](docs/ru/security/threat-model.md) | [docs/en/security/threat-model.md](docs/en/security/threat-model.md) |
| Развёртывание на узле | [docs/ru/deployment.md](docs/ru/deployment.md) | [docs/en/deployment.md](docs/en/deployment.md) |
| Развёртывание в Kubernetes через Helm | [docs/ru/helm.md](docs/ru/helm.md) | [docs/en/helm.md](docs/en/helm.md) |
| Эксплуатационный runbook | [docs/ru/runbooks/operations.md](docs/ru/runbooks/operations.md) | [docs/en/runbooks/operations.md](docs/en/runbooks/operations.md) |
| Подпись манифестов и сравнение CIDR | [docs/ru/manifest-and-diff.md](docs/ru/manifest-and-diff.md) | [docs/en/manifest-and-diff.md](docs/en/manifest-and-diff.md) |
| Замеры производительности | [docs/ru/benchmarks.md](docs/ru/benchmarks.md) | [docs/en/benchmarks.md](docs/en/benchmarks.md) |
| Зеркалирование и релизы | [docs/ru/releasing.md](docs/ru/releasing.md) | [docs/en/releasing.md](docs/en/releasing.md) |
| Справочник конфигурации и CLI | [docs/ru/configuration.md](docs/ru/configuration.md) | [docs/en/configuration.md](docs/en/configuration.md) |
| Справочник наблюдаемости | [docs/ru/observability.md](docs/ru/observability.md) | [docs/en/observability.md](docs/en/observability.md) |
| Источники данных и API-провайдеры | [docs/ru/data-sources.md](docs/ru/data-sources.md) | [docs/en/data-sources.md](docs/en/data-sources.md) |
| Клиент IP intelligence (TLS 1.3) | [docs/ru/ipintel-client.md](docs/ru/ipintel-client.md) | [docs/en/ipintel-client.md](docs/en/ipintel-client.md) |
| Контракт circuit breaker | [docs/ru/circuit-breaker.md](docs/ru/circuit-breaker.md) | [docs/en/circuit-breaker.md](docs/en/circuit-breaker.md) |
| Справочник фида GoBGP Schema v2 | [docs/ru/specs/gobgp-feed-schema-v2.md](docs/ru/specs/gobgp-feed-schema-v2.md) | [docs/en/specs/gobgp-feed-schema-v2.md](docs/en/specs/gobgp-feed-schema-v2.md) |
| Справочник профиля split-tunnel для ocserv | [docs/ru/specs/ocserv-split-tunnel.md](docs/ru/specs/ocserv-split-tunnel.md) | [docs/en/specs/ocserv-split-tunnel.md](docs/en/specs/ocserv-split-tunnel.md) |
| Справочник CLI grctl | [docs/ru/specs/grctl-cli.md](docs/ru/specs/grctl-cli.md) | [docs/en/specs/grctl-cli.md](docs/en/specs/grctl-cli.md) |
| Справочник control plane API | [docs/ru/specs/control-plane-api.md](docs/ru/specs/control-plane-api.md) | [docs/en/specs/control-plane-api.md](docs/en/specs/control-plane-api.md) |
| Глоссарий | [docs/ru/glossary.md](docs/ru/glossary.md) | [docs/en/glossary.md](docs/en/glossary.md) |
| Стандарт документации | [docs/ru/standards/documentation.md](docs/ru/standards/documentation.md) | [docs/en/standards/documentation.md](docs/en/standards/documentation.md) |
| Шаблоны документов | [docs/ru/templates/README.md](docs/ru/templates/README.md) | [docs/en/templates/README.md](docs/en/templates/README.md) |
| Стандарт именования | [docs/ru/standards/naming.md](docs/ru/standards/naming.md) | [docs/en/standards/naming.md](docs/en/standards/naming.md) |
| Стиль кода Go | [docs/ru/standards/coding-style.md](docs/ru/standards/coding-style.md) | [docs/en/standards/coding-style.md](docs/en/standards/coding-style.md) |
| Архитектурные решения (ADR) | [docs/ru/adr/README.md](docs/ru/adr/README.md) | [docs/en/adr/README.md](docs/en/adr/README.md) |
| Предложения RFC | [docs/ru/rfc/README.md](docs/ru/rfc/README.md) | [docs/en/rfc/README.md](docs/en/rfc/README.md) |

## Лицензия

Проект распространяется под лицензией [MIT](LICENSE).
