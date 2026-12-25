---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Подпись манифестов GoBGP и сравнение наборов CIDR

Руководство описывает криптографическую подпись JSON-фидов GoBGP (`internal/manifest`) и точное сравнение адресных наборов CIDR произвольной разрядности (`diff.go`). Операторы используют эти режимы для проверки целостности фида и блокировки аномальной потери маршрутов.

## Подпись фида GoBGP

Создайте обычный файл с правами `0600` (64 hex-символа — 32 случайных байта) вне каталога публикации фида и передайте `--manifest-out` и `--manifest-key-file` вместе с `--target=gobgp-feed --mode=render`:

```bash
georoute \
  --country=UZ \
  --target=gobgp-feed \
  --mode=render \
  --gobgp-community=64512:201,64512:202 \
  --gobgp-local-pref=200 \
  --gobgp-next-hop=192.0.2.1 \
  --gobgp-exclude-file=/etc/georoute/protected.txt \
  --target-output=/var/lib/georoute/uz-feed.json \
  --manifest-out=/var/lib/georoute/uz-feed.manifest \
  --manifest-key-file=/etc/georoute/manifest.key
```

Правила работы с ключом:

- `--manifest-key-file` имеет приоритет над `GEOROUTE_MANIFEST_KEY_HEX`, открывается с `O_NOFOLLOW` и обязан быть обычным файлом с правами `0600`.
- Канонические пути ключа, JSON-фида и манифеста не должны совпадать.
- В режиме `--dry-run` файлы на диск не записываются.

## Офлайн-проверка подписанного фида

```bash
georoute \
  --verify-manifest=/var/lib/georoute/uz-feed.manifest \
  --verify-feed=/var/lib/georoute/uz-feed.json \
  --manifest-key-file=/etc/georoute/manifest.key
```

Проверка принимает обычные файлы размером до 32 МиБ для фида и до 4 КиБ для манифеста и возвращает код `0` только при совпадении MAC за константное время:

- `sha256` вычисляется от канонического представления JSON по [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) (JCS). Дробные числа, экспоненциальная запись, дублирующиеся ключи, некорректный UTF-8 и целые вне диапазона `[-(2^53 - 1), 2^53 - 1]` отклоняются.
- `salt` содержит 16 криптостойких случайных байт в нижнем hex-регистре.
- `hmacSha256` аутентифицирует 32 байта дайджеста ключом, выведенным через [HKDF-SHA-256](https://www.rfc-editor.org/rfc/rfc5869) с контекстом `georoute-gobgp-manifest-v1`.

## Сравнение наборов CIDR и ограничение доли потерь

Команда сравнивает два файла CIDR (до 1 МиБ каждый, комментарии `#` разрешены) и завершается с ошибкой при превышении порога удалённых адресов `num/den`:

```bash
georoute \
  --diff-prev=/var/lib/georoute/prev.txt \
  --diff-next=/var/lib/georoute/next.txt \
  --max-drop-ratio=1/10
```

В stdout выводится канонический JSON-объект RFC 8785 со следующими полями:

- `added` и `removed`: минимальные непересекающиеся покрытия CIDR добавленного и удалённого адресного пространства.
- `prev_addr_count`, `next_addr_count`, `added_addr_count`, `removed_addr_count` и `unchanged_count`: точные десятичные строки `math/big` без потери точности на 128-битных адресах IPv6.
- `drop_ratio`: несократимая дробь `removed_addr_count / prev_addr_count` (`0/1` для пустой базы). При превышении `--max-drop-ratio` процесс выводит отчёт и завершается с кодом `1`.
