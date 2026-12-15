# Приоритет алерта по данным DefectDojo

ДД используется только для чтения. Карточки, Test, Engagement и типы не создаются,
не изменяются и не удаляются. Сервис не отправляет сообщения в мессенджер:
он возвращает приоритет и доказательства в `GET /cves/{request_id}` для потребителя алертов.

## Ход обработки

1. `POST /cves` сохраняет CVE в Redis.
2. Worker сначала дополняет политику CodeScoring и подтверждает запись.
3. Находит затронутые компоненты и проекты, готовит обычный алерт.
4. Готовый алерт и задание проверки ДД сохраняются атомарно. Уже можно читать обычный результат.
5. Тот же worker находит Product с точным `project.name` CodeScoring:
   `GET /api/v2/products/?name_exact=<имя проекта>`. Ответ по предоставленной схеме
   уже содержит `product_meta`: дополнительный GET по ID для этих полей не нужен.
6. Читает дополнительные поля `EXTERNAL` и `DEPLOYED_REGIONS` как пары `name`/`value`.
7. Независимо от EXTERNAL читает все страницы конечных точек:
   `GET /api/v2/endpoints/?product=<ID Product>` и проверяет `host`.
8. Применяет два равноправных признака через ИЛИ: EXTERNAL=TRUE либо подходящий домен
   дают `high`. Если положительных признаков нет — `normal`. Никакие CVE не исключаются.

У одной CVE может быть несколько проектов: повышается приоритет только совпавших проектов.
На уровне CVE стоит `high`, если хотя бы один её проект получил `high`.
В рамках одной ревизии список конечных точек читается один раз для каждого проекта,
даже если в нём несколько CVE/компонентов. Один и тот же HTTP-клиент используется для
локальной заглушки и настоящего ДД. `main` и `cves` больше не используются.

EXTERNAL и наличие домена — признаки проекта для приоритета. Это не доказательство доступности
конкретного компонента через указанную точку и не изменение CVSS/критичности CVE.
Статус конечной точки сохраняется как сообщил ДД; фильтра по Active/Mitigated пока нет.
Сервис не делает DNS-запросов и не обращается к самим конечным точкам.

## Дополнительные поля и правило ИЛИ

`Product.product_meta` по API v2 — массив объектов `{"name":"EXTERNAL","value":"TRUE"}`.
Значения — строки. Пробелы и регистр нормализуются; TRUE/FALSE разбираются явно,
значение FALSE не превращается в true из-за непустой строки. Отсутствие EXTERNAL
сохраняется как `external=null`, а не выдуманное false. INTERNAL=TRUE не отменяет
EXTERNAL=TRUE. CRITICALITY и PROD_DEPLOYED дополнительных условий для приоритета не задают.

| EXTERNAL | Подходящий домен | Приоритет | Причины |
| --- | --- | --- | --- |
| TRUE | Нет | high | external |
| TRUE | Есть | high | external, endpoint_domain |
| FALSE или отсутствует | Есть | high | endpoint_domain |
| FALSE или отсутствует | Нет | normal | Нет |

`DEPLOYED_REGIONS` разбирается из строки вроде `RU,BY,KZ,AE,SA,QA` в список кодов.
Регионы — контекст алерта; они не угадываются по TLD и сами по себе не повышают приоритет.
Неизвестный EXTERNAL, конфликтующие дубли TRUE/FALSE или повреждённые дополнительные
поля дают ошибку проверки метаданных и повтор. Ошибка одной проверки не блокирует вторую:
EXTERNAL=TRUE сохраняет high при сбое конечных точек; подходящий домен сохраняет high
при ошибке метаданных. В результате отдельно видны состояния обоих источников.

## Настройки

```dotenv
DEFECTDOJO_ENABLED=true
DEFECTDOJO_URL=https://dojo.example.org
DEFECTDOJO_TOKEN=YOUR_TOKEN
DEFECTDOJO_RETRY_INTERVAL=60
DEFECTDOJO_PRIORITY_DOMAINS=goldapple.ru,goldapple.by,goldapple.kz,goldapple.ae,goldapple.sa,goldapple.qa
```

URL — origin без `/api/v2/`. Токен API v2 хранится в `.env`, заголовок
`Authorization: Token <ключ>` формируется клиентом. Достаточно прав чтения Products
и Endpoints нужных проектов, включая дополнительные поля Product. По умолчанию интеграция отключена. TLS проверяется,
редиректы выключены, адреса из `next` не используются для передачи токена на чужой хост.

Список доменов через запятую — настраиваемое правило, а не утверждение об их внешней
доступности или полный реестр доменов организации. Совпадение — сам домен либо его
поддомен с границей по точке. Регистр и завершающая точка DNS нормализуются:

| Конечная точка | При домене `goldapple.ru` |
| --- | --- |
| `goldapple.ru` | Совпадение |
| `api.goldapple.ru` | Совпадение |
| `plaid-orders.goldapple.ru` | Совпадение |
| `goldapple.ru.example.com` | Нет |
| `evilgoldapple.ru` | Нет |
| `plaid-orders.example.com` | Нет |

Отдельный корневой домен Plaid нужно добавить полным именем. Префикс `plaid-` сам
по себе не считается правилом принадлежности. Китай не включён. Wildcard, URL,
пути, порты и IP вместо домена в настройке не принимаются. Поле `host` ДД по схеме
содержит только hostname; некорректный hostname не повышает приоритет.

## Результат

В каждом `alert.cves[]` есть `priority`: `normal` или `high`.
В каждом `matches[]` дополнительно возвращаются:

```json
{
  "priority": "high",
  "priority_reasons": ["endpoint_domain"],
  "external": false,
  "deployed_regions": ["RU", "BY", "KZ", "AE", "SA", "QA"],
  "priority_check": "checked",
  "priority_stale": false,
  "priority_endpoints": [
    {"id":1,"host":"api.goldapple.ru","protocol":"https","port":443,
     "path":"orders","status":"Active","matched_domain":"goldapple.ru"}
  ]
}
```

Это фрагмент совпадения: поля проекта, компонента, PURL, файлов и источников остаются.
`matched_domain` объясняет, почему приоритет повышен. Userinfo, query и fragment
конечных точек в результат не включаются.

Поле верхнего уровня `defectdojo` содержит состояние проверки, домены правила,
проекты CodeScoring с ID Product, количество конечных точек, совпавшие точки,
время проверки, ошибки, исключённые проекты и время следующей попытки.
В `defectdojo.projects[]` также возвращаются `external`, `deployed_regions`,
`priority_reasons`, `metadata_status`, `endpoints_status`, `metadata_stale`, `endpoints_stale`.
`priority_reasons` объясняет, каким признаком получен high, в том числе когда подходящих
конечных точек нет, а EXTERNAL=TRUE.

- `defectdojo=null`, `priority_check=disabled`: проверка для заявки не назначалась.
- `pending`: ожидает или выполняется. Пока нет подтверждения, обычный алерт доступен.
- `checked`: все найденные проекты проверены; это не подтверждение отсутствия уязвимости.
- `partial`: есть ошибки или пропущенные проекты.
- У проекта `error`: проверка не завершена, назначается повтор.
- У проекта `skipped`: Product не найден или имена неоднозначны; повторов для него в этой заявке нет.

`normal` с `error`/`pending`/`skipped` не означает, что домены проверены и отсутствуют.
Надо учитывать `priority_check`. Если прежняя успешная проверка давала `high`, а
обновление не удалось, соответствующие доказательства сохраняются с `priority_stale=true`;
приоритет автоматически не понижается на основании сетевой ошибки.
Ошибки не скрывают положительный признак, который удалось прочитать в текущей попытке.
Например, при свежем EXTERNAL=TRUE и недоступных конечных точках будет high с причиной
external, `metadata_status=checked`, `endpoints_status=error` и назначенным повтором.

`status=ready` означает готовность основной обработки CVE, даже если проверка ДД
ещё идёт. `revision` относится к базовому алерту. При завершении обогащения приоритет
в ответе может измениться без изменения `revision`; следует также смотреть состояние
и `updated_at` блока `defectdojo`. Изменение конечных точек ДД постоянно не отслеживается:
успешная проверка повторяется при новой ревизии поиска или новой заявке.

## Ошибки, Redis и повторы

Готовый результат не блокируется недоступностью ДД. Сбой HTTP, таймаут, неполный
JSON или отсутствие прав сохраняют ошибку и повтор по `DEFECTDOJO_RETRY_INTERVAL`.
Повторы не ограничены. Ошибки конфигурации требуют исправления настроек.
Если поиск по доступным токену Product вернул ноль или несколько точных совпадений,
пишется лог с именем проекта, ставится `skipped`, запросы этого проекта прекращаются
до конца заявки, в том числе при новых ревизиях. Другие проекты продолжают проверяться.
После исправления Product повтор можно запустить новой заявкой `POST /cves`.

Используются прежняя очередь `cve:defectdojo:pending`, блокировки с TTL/продлением
и Lua-проверкой владельца. Результат чтения записывается в Hash заявки в поле
`defectdojo_endpoints`; чтение старых данных отправки карточек в поле `defectdojo`
больше не выполняется. Старые незавершённые задания этой очереди после обновления
обрабатываются только как чтение конечных точек. В ДД записи не выполняются.

Результат каждого проекта сохраняется отдельно. Перезапуск продолжает незавершённые
проверки. Когда остались только `checked`/`skipped`, задание удаляется из очереди
атомарно с сохранением результата. Данные заявки остаются до явного удаления Redis.
Новый режим не удаляет карточки, которые могли быть созданы прежней версией сервиса.
Обновление файлов требует пересборки и перезапуска worker; уже запущенный старый
контейнер продолжает выполнять старый код до остановки.

## Локальная демонстрация

`dev/mock_defectdojo.py` поддерживает только GET Products и Endpoints по предоставленной
схеме **API v2 версии 3.4.202**, включая `Product.product_meta`. Связанные с записью карточек ручки удалены из мока.
Данные синтетические и не подтверждают реальные уязвимости/адреса организации.
У `example/orders-api` есть `api.goldapple.ru` и `plaid-orders.goldapple.kz`,
у `example/reports-api` — `reports.example.test`. Оба имеют EXTERNAL=FALSE.
Отдельный синтетический Product `example/external-api` содержит EXTERNAL=TRUE и регионы
AE/SA/QA без подходящих конечных точек; в Docker-тесте он связан с дополнительной тестовой CVE.

Папка `dev/` исключена пользовательским `.gitignore`: при переносе через Git моки
нужно включить отдельно. Рабочий образ не содержит моки; Compose монтирует их локально.
Скопируйте `.env.example` в `.env.dojo-local` и задайте:

```dotenv
REDIS_URL=redis://redis:6379/0
CODESCORING_URL=http://mock-codescoring:8081
CODESCORING_TOKEN=test-token
CODESCORING_POLICY_ID=1
CODESCORING_CVE_LIST_PATH=/children/0/value/items
CVE_RECORD_URL=http://mock-codescoring:8081
GITHUB_ADVISORY_URL=http://mock-codescoring:8081
GITHUB_TOKEN=
OSV_URL=http://mock-codescoring:8081
DEFECTDOJO_ENABLED=true
DEFECTDOJO_URL=http://mock-defectdojo:8083
DEFECTDOJO_TOKEN=dojo-test-token
DEFECTDOJO_RETRY_INTERVAL=60
DEFECTDOJO_PRIORITY_DOMAINS=goldapple.ru,goldapple.by,goldapple.kz,goldapple.ae,goldapple.sa,goldapple.qa
```

PowerShell, каждая команда в одну строку:

```powershell
docker compose --env-file .env.dojo-local --profile mock --profile dojo-mock up --build -d --force-recreate --wait
curl.exe --% http://localhost:8000/cves -H "Content-Type: application/json" -d "{\"cves\":[\"CVE-2026-40894\",\"CVE-2026-1234567\"]}"
curl.exe "http://localhost:8000/cves/ID_ИЗ_ОТВЕТА" | ConvertFrom-Json | ConvertTo-Json -Depth 100
curl.exe "http://localhost:8083/api/v2/endpoints/?product=100" -H "Authorization: Token dojo-test-token" | ConvertFrom-Json | ConvertTo-Json -Depth 100
```

Дождитесь `defectdojo.status=checked`: первая CVE должна иметь `high`, вторая —
`normal`, обе остаются в алерте. Никаких Findings, Test или Engagement сервис не создаёт.

Быстрые тесты:

```bash
python -m pytest -q tests/test_defectdojo.py tests/test_mock_defectdojo.py tests/test_defectdojo_contract.py
```

Проверки очередей, перезапуска, потери Redis-checkpoint и блокировок требуют отдельного
localhost Redis через `CVE_TEST_REDIS_URL`, как описано в README:

```bash
python -m pytest -q tests/test_defectdojo_enrichment.py
```

Сквозной прогон сам создаёт и удаляет отдельный Compose-проект со случайными localhost
портами. Использует `.env.example`, личный `.env` не читает; все адреса источников
принудительно заменяются локальными моками. Для Windows PowerShell:

```powershell
$env:CVE_TEST_DOCKER="1"
python -m pytest -q tests/test_defectdojo_e2e.py
Remove-Item Env:CVE_TEST_DOCKER
```

Для macOS/Linux: `CVE_TEST_DOCKER=1 python -m pytest -q tests/test_defectdojo_e2e.py`.
Проверяется сохранение обычных алертов при недоступности ДД, восстановление worker,
повышение приоритета по каждому из двух равноправных признаков и неизменность данных ДД
при повторной заявке. Проверены обе причины одновременно, FALSE без отрицания домена,
INTERNAL=TRUE вместе с EXTERNAL=TRUE, неизвестные поля и независимые ошибки чтения.
Мок не проверяет реальные права токена и полноту конечных точек вашего экземпляра ДД.
