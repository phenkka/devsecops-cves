# Mattermost — автоматическая отправка алертов

## Как устроена отправка

После сбора данных сервис отправляет отдельное сообщение для каждой новой CVE через incoming webhook

Для каждой CVE сообщение показывает серьезность, результат поиска и количество проектов. Проекты сгруппированы по приоритету и пакету. У пакета «Тык» открывает его карточку в CodeScoring, у проекта — карточку ассета в DefectDojo. Известные исправленные версии указаны в скобках рядом с пакетом

## Где это реализовано

| Файл | Назначение |
|---|---|
| [service/mattermost.py](../service/mattermost.py) | Проверка настройки webhook, HTTP-клиент и проверка подтверждения |
| [service/funcs/prepare_mattermost.py](../service/funcs/prepare_mattermost.py) | Формирование Markdown-сообщения из публичного результата заявки |
| [service/funcs/send_mattermost.py](../service/funcs/send_mattermost.py) | Проверка готовности данных, отправка и сохранение состояния доставки |
| [service/tasks.py](../service/tasks.py) | `prepare_notifications`, `notify_mattermost` и ретраи Celery |

## Настройки

| Переменная | Назначение |
|---|---|
| `MATTERMOST_WEBHOOK_URL` | Полный адрес incoming webhook, полученный в настройках интеграции Mattermost |
| `MATTERMOST_CHANNEL` | Служебное имя канала из его URL. Пустое значение использует канал, выбранный в настройках webhook |
| `MATTERMOST_RETRY_INTERVAL` | Интервал ожидания данных и повторных попыток, по умолчанию 60 секунд |

Непустой `MATTERMOST_WEBHOOK_URL` включает отправку. Значения передаются в окружение worker

```dotenv
MATTERMOST_WEBHOOK_URL=https://{mattermost_host}/hooks/{webhook_id}
MATTERMOST_CHANNEL={channel_name}
MATTERMOST_RETRY_INTERVAL=60
```

Вместо шаблона указывается полный адрес существующего webhook. При заполненном `MATTERMOST_CHANNEL` его значение передается в поле `channel` запроса. Для выбора канала через это поле настройки webhook должны разрешать отправку в указанный канал

При пустом `MATTERMOST_CHANNEL` используется канал, выбранный в настройках webhook. Пробелы по краям значения удаляются

Например, для канала со служебным именем `devsecops-cve-alerts` задается `MATTERMOST_CHANNEL=devsecops-cve-alerts`

## Когда сообщение готово к отправке

После подтверждения политики Celery запускает поиск и подготовку по новым CVE. Если включен ДД, перед отправкой проверяются найденные проекты. Отсутствие или неоднозначность Product показывается в алерте. Временная ошибка проверки вызывает ретрай подготовки

## Как выполняется запрос

`prepare_mattermost()` формирует текст. `MattermostClient.post_message()` отправляет JSON в адрес webhook

```json
{
  "channel": "devsecops-cve-alerts",
  "text": "Сформированное сообщение по заявке"
}
```

Клиент использует HTTP POST и JSON. Успех подтверждается HTTP `200` с телом `ok`. Формат запроса и подтверждения описан в [документации Mattermost](https://docs.mattermost.com/developers/integrate/webhooks/incoming)

Для HTTP-клиента заданы `timeout=10`, `follow_redirects=False` и `trust_env=False`. Адрес webhook маскируется в информационных сообщениях HTTP-клиента, чтобы журнал сохранял сведения об отправке с защищенным адресом интеграции

## Как выглядит сообщение

Ниже пример на условных данных проекта

**🔎 CVE-2026-40894**

Серьезность **medium** · Поиск `confirmed` · Проекты **1**

**🔴 Высокий приоритет**

📦 `opentelemetry.api 1.9.0` · [Тык](https://codescoring.example.org/cabinet/catalog/packages/715) · (испр. в `1.15.3`)\
📁 `example/orders-api` · [Тык](https://dojo.example.org/asset/100)

Сначала показаны совпадения с высоким приоритетом. `confirmed` означает, что совпадения нашлись и напрямую в CodeScoring, и по данным хотя бы одного из внешних источников. [Правила определения статуса поиска](codescoring.md#как-данные-попадают-в-алерт)

Сообщение для каждой CVE передается своим запросом webhook. Для длинного текста Mattermost поддерживает разделение на последовательные публикации по лимиту размера поста. Это поведение описано в [документации incoming webhooks](https://docs.mattermost.com/developers/integrate/webhooks/incoming)

## Как определяется повторная CVE

Повтором считается CVE, которая уже была в выбранном списке блок-политики до его обновления. Проверка выполняется по CodeScoring, поэтому вручную добавленные CVE тоже пропускаются. Если все CVE уже есть в политике, задача заканчивается после ее проверки

## Как повторяется доставка

`prepare_notifications` передает готовый текст отдельной задаче `notify_mattermost`. Она отправляет сообщения последовательно и исключает каждое подтвержденное сообщение из списка. Если Mattermost вернул ошибку, Celery получает оставшиеся сообщения в параметрах ретрая. При повторе worker продолжает с первого сообщения без подтверждения

Если Mattermost принял сообщение, а ответ потерялся, очередная попытка может отправить его повторно. В журнале worker указан ID задачи

## Локальная проверка

Профиль Compose `mattermost-mock` запускает локальный обработчик того же формата webhook. Для подключения worker к нему используются следующие настройки

```dotenv
MATTERMOST_WEBHOOK_URL=http://mock-mattermost:8085/hooks/test-hook
MATTERMOST_CHANNEL=cve-alerts
MATTERMOST_RETRY_INTERVAL=5
```

Отправленные payload доступны на локальной ручке `GET http://localhost:8085/messages`. Подробности мока находятся в [dev/mock_mattermost.py](../dev/mock_mattermost.py)

Общий процесс описан в [описании сервиса](service.md), задачи и повторные попытки — в [документе о Celery](celery.md)
