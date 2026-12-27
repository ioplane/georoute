---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "template"
template: "../templates/README.md"
---

# Шаблоны документов

Каталог предназначен для авторов, которые добавляют документ в `georoute`. Он помогает выбрать один шаблон и создать английскую и русскую версии. В результате пара получает структуру, которую требует [стандарт документации](../standards/documentation.md).

## Выбор шаблона

```mermaid
flowchart TD
    Start{"Что нужно читателю?"}
    Start -->|"Решение или предложение"| Decided{"Решение готово к записи?"}
    Decided -->|"Да"| ADR["adr.md"]
    Decided -->|"Нет, нужно рассмотрение"| RFC["rfc.md"]
    Start -->|"Порядок действий"| Live{"Документ описывает обслуживание или восстановление рабочей среды?"}
    Live -->|"Да"| Runbook["runbook.md"]
    Live -->|"Нет"| Howto["howto.md"]
    Start -->|"Точные значения"| Reference["reference.md"]
    Start -->|"Объяснение устройства"| Architecture["architecture.md"]
```

| Шаблон | Вопрос читателя | Каталог нового документа |
|---|---|---|
| [architecture.md](architecture.md) | Почему система работает именно так? | `docs/{en,ru}/architecture/` |
| [howto.md](howto.md) | Как выполнить эту задачу? | `docs/{en,ru}/howto/` |
| [reference.md](reference.md) | Каковы точные флаг, поле или код? | `docs/{en,ru}/reference/` |
| [runbook.md](runbook.md) | Как обслужить или восстановить эту среду? | `docs/{en,ru}/runbooks/` |
| [adr.md](adr.md) | Что решено и почему? | `docs/{en,ru}/adr/` |
| [rfc.md](rfc.md) | Какое изменение предложено? | `docs/{en,ru}/rfc/` |

## Создание пары документов

Пример создаёт руководство с именем `render-cidr-file`. Замените имя и шаблон для своего документа.

1. Создайте целевые каталоги:

   ```bash
   mkdir -p docs/en/howto docs/ru/howto
   ```

2. Скопируйте английский шаблон:

   ```bash
   cp docs/en/templates/howto.md docs/en/howto/render-cidr-file.md
   ```

3. Скопируйте русский шаблон:

   ```bash
   cp docs/ru/templates/howto.md docs/ru/howto/render-cidr-file.md
   ```

4. Замените содержание примера. Удалите каждый блок, который начинается с `Указание:`.
5. Укажите в `last_reviewed` дату своей проверки в обоих файлах.
6. Добавьте ссылку в английскую и русскую страницы навигации.
7. Добавьте пару в индекс Git:

   ```bash
   git add docs/en/howto/render-cidr-file.md docs/ru/howto/render-cidr-file.md
   ```

8. Запустите проверку политики внутри контейнера разработки:

   ```bash
   go run ./cmd/repoquality
   ```

   Ожидаемый результат: код выхода `0` и строка, которая начинается с этого текста:

   ```text
   repoquality ok:
   ```

Для ADR или RFC сначала выделите номер в [реестре ADR](../adr/README.md) или [реестре RFC](../rfc/README.md). Назовите файл `NNNN-<kebab-slug>.md`.

## Правила для копии

- Сохраняйте порядок разделов. В runbook сохраняйте также их номера.
- Относительные ссылки шаблонов работают во всех каталогах той же глубины, например `docs/ru/howto/`.
- Для документа непосредственно в `docs/ru/` сократите каждую относительную ссылку на один уровень.
- Меняйте шаблон и его английскую версию в одном merge request.
