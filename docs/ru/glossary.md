---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "reference"
template: "templates/reference.md"
---

# Глоссарий

Справочник предназначен для операторов и разработчиков, которые читают код, конфигурацию или инструкции `georoute`. Он определяет единые термины и сокращения. Используйте его, чтобы найти точное значение термина и писать его одинаково.

## Связь терминов

Диаграмма ведёт префиксы от источников до control plane и data plane.

```mermaid
flowchart LR
    Sources["Источники"] --> Cover["Минимальное покрытие CIDR"]
    Cover --> Oracle["Оракул разности"]
    Oracle --> Breaker["Circuit breaker"]
    Breaker --> Control["Control plane: маршруты BGP"]
    Breaker --> Data["Data plane: наборы nftables"]
    Breaker --> Feed["Фид GoBGP"]
    Feed --> Manifest["Манифест с подписью JCS (RFC 8785)"]
    Data --> Mark["fwmark"]
    Mark --> PBR["PBR: таблица маршрутизации ядра"]
```

## Термины

| Термин | Определение |
|---|---|
| **Минимальное покрытие CIDR** | Единственный отсортированный набор попарно непересекающихся префиксов CIDR без соседних сливаемых пар, который покрывает точное множество IP-адресов. Его вычисляет `cover.Aggregate`. |
| **Circuit breaker** | Необязательная проверка, которая блокирует обновление цели, если новое покрытие слишком отличается от последнего зафиксированного. См. [контракт circuit breaker](circuit-breaker.md). |
| **Control plane (плоскость управления)** | Создание маршрутов BGP и их анонс соседям через FRR (`bgpd`), фиды GoBGP или политики `route-map` Cisco IOS XE. |
| **Data plane (плоскость данных)** | Классификация и пересылка пакетов через интервальные наборы Linux `nftables` (`inet pbr`), `fwmark` и политики маршрутизации ядра (`ip rule`). |
| **Оракул разности (difference oracle)** | Проверка граничных точек в `verifyDifferenceOracle`. Она подтверждает `out == source \ blocklists` в точках `{first(p), last(p), first(p)-1, last(p)+1}` каждого интервала `p`. |
| **Блок маркеров FRR** | Пара комментариев с отступом в два пробела (`! BEGIN-<CC>-FEED-V{4,6}` / `! END-<CC>-FEED-V{4,6}`). Она ограничивает строки `network`, которыми `georoute` управляет в `frr.conf`. |
| **`fwmark`** | Метка пакета Linux skb. Её задаёт `nftables` (`meta mark set 0x201`), а проверяет `ip rule fwmark 0x201 lookup 100`. |
| **Helm OCI chart** | Пакет `georoute` для Kubernetes в реестре Open Container Initiative (OCI) по адресу `oci://ghcr.io/ioplane/charts/georoute`. Доступен с `v2.3.0`. См. [руководство Helm](helm.md). |
| **JCS (RFC 8785)** | JSON Canonicalization Scheme. Схема создаёт детерминированные последовательности байтов JSON в UTF-8 для криптографической подписи в `internal/manifest`. |
| **Keyless OIDC Cosign** | Подпись Cosign, которая использует краткосрочную идентичность GitHub Actions OpenID Connect (OIDC) вместо постоянного ключа. Её создаёт `cmd/cimetadata cosign-sign`. Доступна с `v2.3.0`. |
| **Make-before-break** | Порядок инкрементального обновления. Покрывающие и новые строки `network` выполняются до отзыва `no network`, а обновление `nftables` — до анонса BGP. |
| **PBR** | Policy-Based Routing, маршрутизация на основе политик. Ядро выбирает таблицу по атрибутам пакета (`fwmark`), а не только по самому длинному префиксу назначения в основной FIB. |
| **SLSA Build Provenance** | Подписанное утверждение, которое связывает артефакт релиза с исходным кодом и процессом сборки по Supply-chain Levels for Software Artifacts (SLSA). Его создаёт `actions/attest`. Доступно с `v2.3.0`. См. [процесс релиза](releasing.md). |

## Примеры

Этот dry run вычисляет минимальное покрытие и показывает размер каждого набора `nftables`:

```bash
sudo georoute --country=UZ --dry-run
```

В примере опущены поля `time` и `run_id`:

```text
level=INFO msg="dry-run summary" country=uz nft_set_v4=uz_v4 v4_count=<N> nft_set_v6=uz_v6 v6_count=<N>
```

Проверьте происхождение сборки загруженного архива релиза:

```bash
gh attestation verify georoute_2.3.0_linux_amd64.tar.gz --repo ioplane/georoute
```

Ожидаемый результат: код выхода `0`.

## Связанные документы

- [Архитектура](architecture.md)
- [Стандарт именования](standards/naming.md)
- [Справочник конфигурации и CLI](configuration.md)
