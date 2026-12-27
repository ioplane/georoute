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

`georoute` синхронизирует плоскость управления BGP и плоскость данных Linux `nftables` на гео-разделённых пограничных узлах без засорения основной таблицы маршрутизации ядра (FIB). Из одиночного снимка RIPE Stat или сервиса IP intelligence (TLS 1.3) — либо путём объединения 5 реестров RIR, IPinfo, IPLocate, DB-IP, IP2Location/IP2Proxy, RFC 8805 Geofeed, дампов MRT BGP RIB и RPKI VRP в 128-битном интервальном движке — утилита строит точное минимальное покрытие CIDR и атомарно применяет изменения в FRR + `nftables`, JSON-фиды GoBGP, текстовые списки CIDR или маршрутизаторы Cisco IOS XE.

## Ключевые возможности

- **Автономный мульти-источниковый движок приоритетов:** объединяет открытые базы (5 реестров RIR, RFC 8805 geofeed, DB-IP Lite, IPLocate CC BY 4.0, дампы RouteViews/RIPE RIS MRT RIB через BGPKIT Broker, `bgp.tools`, RFC 6811 RPKI VRP) и провайдеров с API-ключами (базы IPinfo Lite/Core/Plus + REST API `/AS{asn}` и `/batch`, выгрузки IPLocate, IP2Location/IP2Proxy Lite) через 128-битный sweep-line с разбиением по политикам (`201` ISP, `202` облака/хостинг, `203` CDN, `block` VPN/прокси).
- **Разделение control plane и data plane:** анонсирует префиксы страны соседям через FRR BGP (`network <cidr> route-map MARK-<CC>-EXIT`) и перенаправляет трафик за O(log n) через interval-сеты `nftables` (`inet pbr <cc>_v4`, `<cc>_v6`) и `fwmark` policy routing.
- **Безопасный порядок транзакций:** проверяет синтаксис кандидата FRR (`vtysh -C`) до изменения `nftables`, атомарно обновляет `nft -f -` до BGP-анонса, сериализует параллельные страны (`georoute@ru`, `georoute@uz`) через `.georoute-frr.lock` и поддерживает инкрементальные дельты `vtysh -f`.
- **Fail-closed защита входных данных:** отклоняет пустые фиды, маршруты по умолчанию `/0`, неканонические маски, символьные ссылки (`O_NOFOLLOW`) и превышение лимитов памяти; при временных сбоях (`5xx`, `408`, `429`) использует проверенный по CRC32 gzip-кэш.
- **Аутентифицированные целевые артефакты:** формирует детерминированные JSON-фиды GoBGP с криптографическим манифестом RFC 8785 JCS + HKDF-SHA-256, вычисляет точную разность наборов CIDR (`--max-drop-ratio`) и генерирует конфигурации Cisco IOS XE с проверкой `known_hosts` по SSH.
- **Наблюдаемость:** по умолчанию HTTP выключен. Укажите `--refresh-interval=12h --http-addr=127.0.0.1:9090`
  для доступа к `/live`, `/ready` и метрикам Prometheus на `/metrics`. В журналах JSON каждый цикл имеет свой `run_id`.
  HTTP доступен только в режиме демона. Флаг `--enable-pprof` требует адреса loopback.

## Схема работы

```mermaid
flowchart TD
    Source["Источник префиксов (RIPE Stat HTTPS или TLS 1.3 IP Intelligence)"] --> Validate["Строгий разбор, защита от /0, extras и вычитание блок-листов"]
    Validate --> Cover["Точное минимальное покрытие CIDR (IPv4 + IPv6)"]
    Cover --> Target{"--target"}
    Target -->|"frr (по умолчанию)"| Stage["Проверка синтаксиса vtysh -C (.georoute-frr.lock)"]
    Stage --> Nft["Атомарная замена сетов nft -f - (inet pbr <cc>_v4 / <cc>_v6)"]
    Nft --> FRR["Атомарная запись frr.conf + frr-reload.py или дельта vtysh"]
    Target -->|"gobgp-feed"| GoBGP["Детерминированный JSON-фид + манифест RFC 8785 HMAC"]
    Target -->|"iosxe"| IOSXE["Кандидат Cisco IOS XE или применение по SSH с пост-проверкой"]
    Target -->|"file"| FileOut["Канонический текстовый список префиксов"]
```

## Установка

### Архивы, пакеты и OCI-образы

[Скачать файлы выпуска](https://github.com/ioplane/georoute/releases/latest)

| ОС | Архитектуры | Файлы |
|---|---|---|
| Linux (`linux`) | `amd64`, `arm64` | `.tar.gz`, `.deb`, `.rpm`, Alpine `.apk`, Arch Linux `.pkg.tar.zst` |
| FreeBSD (`freebsd`) | `amd64`, `arm64` | `.tar.gz`, `.pkg` для `pkg(8)` |
| OpenBSD (`openbsd`), macOS (`darwin`) | `amd64`, `arm64` | `.tar.gz` |

Каждый архив и пакет содержит `georoute.1.gz`. В GitHub Releases также доступны
`SHA256SUMS` и две спецификации состава ПО (SBOM) для каждого архива в форматах CycloneDX и SPDX.

Мультиархитектурный OCI-образ для `linux/amd64` и `linux/arm64`.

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

Форматирование, статический анализ (`golangci-lint` v2.16.0 на максимальном профиле), политики репозитория (`cmd/repoquality`), проверка уязвимостей (`govulncheck`) и тесты с `-race` и `goleak` запускаются в контейнере:

```bash
make podman-ci
```

## Документация

| Раздел | Русский | English |
|---|---|---|
| Карта документации | [docs/ru/index.md](docs/ru/index.md) | [docs/en/index.md](docs/en/index.md) |
| Архитектура и порядок транзакций | [docs/ru/architecture/overview.md](docs/ru/architecture/overview.md) | [docs/en/architecture/overview.md](docs/en/architecture/overview.md) |
| Мульти-источники и внешние API-провайдеры | [docs/ru/data-sources.md](docs/ru/data-sources.md) | [docs/en/data-sources.md](docs/en/data-sources.md) |
| Справочник флагов и переменных | [docs/ru/configuration.md](docs/ru/configuration.md) | [docs/en/configuration.md](docs/en/configuration.md) |
| Руководство по развёртыванию | [docs/ru/deployment.md](docs/ru/deployment.md) | [docs/en/deployment.md](docs/en/deployment.md) |
| Развёртывание в Kubernetes через Helm | [docs/ru/helm.md](docs/ru/helm.md) | [docs/en/helm.md](docs/en/helm.md) |
| Эксплуатационный регламент (Runbook) | [docs/ru/runbooks/operations.md](docs/ru/runbooks/operations.md) | [docs/en/runbooks/operations.md](docs/en/runbooks/operations.md) |
| Клиент IP intelligence (TLS 1.3) | [docs/ru/ipintel-client.md](docs/ru/ipintel-client.md) | [docs/en/ipintel-client.md](docs/en/ipintel-client.md) |
| Подпись манифестов и сравнение CIDR | [docs/ru/manifest-and-diff.md](docs/ru/manifest-and-diff.md) | [docs/en/manifest-and-diff.md](docs/en/manifest-and-diff.md) |
| Модель угроз безопасности | [docs/ru/security/threat-model.md](docs/ru/security/threat-model.md) | [docs/en/security/threat-model.md](docs/en/security/threat-model.md) |
| Стандарты именования и стиля Go | [docs/ru/standards/naming.md](docs/ru/standards/naming.md) | [docs/en/standards/naming.md](docs/en/standards/naming.md) |
| Архитектурные решения (ADR) | [docs/ru/adr/](docs/ru/adr/) | [docs/en/adr/](docs/en/adr/) |

## Лицензия

Проект распространяется под лицензией [MIT](LICENSE).
