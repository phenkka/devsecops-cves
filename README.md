# CVE Service
# локальный запуск через Docker

Инструкция для полного локального прогона: приём CVE, обработка Celery, обновление
политики CodeScoring, проверка ДД и получение результата

## Что нужно

- Запущенный Docker Desktop с Docker Compose
- Терминал в папке проекта
- Свободные порты `8000`, `8081`, `8083` и `6379`
- Файлы `dev/mock_codescoring.py`, `dev/mock_defectdojo.py`, `dev/policy.json`, `dev/discovery.json`
  Папка `dev/` исключена из Git: при переносе проекта через Git её нужно скопировать отдельно

Python на компьютере устанавливать не требуется. Для запросов используются
`curl` в macOS/Linux и `curl.exe` в Windows PowerShell

## 1. Подготовить настройки

Создай отдельный файл `.env.local` в папке проекта

macOS/Linux:

```bash
cp .env.example .env
```

Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

Замени содержимое `.env` на:

```dotenv
REDIS_URL=redis://redis:6379/0
CODESCORING_URL=http://mock-codescoring:8081
CODESCORING_TOKEN=test-token
CODESCORING_POLICY_ID=1
CODESCORING_CVE_LIST_PATH=/children/0/value/items
CELERY_RETRY_INTERVAL=5
CELERY_BEAT_INTERVAL=5
CVE_RECORD_URL=http://mock-codescoring:8081
GITHUB_ADVISORY_URL=http://mock-codescoring:8081
GITHUB_TOKEN=
OSV_URL=http://mock-codescoring:8081
CVE_RECHECK_INTERVAL=3600
DEFECTDOJO_ENABLED=true
DEFECTDOJO_URL=http://mock-defectdojo:8083
DEFECTDOJO_TOKEN=dojo-test-token
DEFECTDOJO_RETRY_INTERVAL=5
DEFECTDOJO_PRIORITY_DOMAINS=goldapple.ru,goldapple.by,goldapple.kz,goldapple.ae,goldapple.sa,goldapple.qa
```

Все источники настроены на локальные моки. Токены выше тестовые; основной `.env`
для этих команд не используется. Данные моков синтетические

## 2. Поднять стенд

Команда одинакова для macOS/Linux и Windows:

```bash
docker compose --env-file .env.local --profile mock --profile dojo-mock up -d --build --force-recreate --wait
```

Запустятся шесть контейнеров: API, Redis, Celery worker, Celery Beat, мок CodeScoring и мок ДД

Посмотреть состояние:

```bash
docker compose --env-file .env.local --profile mock --profile dojo-mock ps
```

Swagger нашего сервиса: [http://localhost:8000/docs](http://localhost:8000/docs)

## 3. Отправить CVE и получить результат

### macOS/Linux

Отправить список:

```bash
curl "http://localhost:8000/cves" -H "Content-Type: application/json" -d '{"cves":["CVE-2026-40894","CVE-2026-1234567","CVE-2099-9999999"]}'
```

Получить результат с читаемым JSON. Замени `ID_ИЗ_ОТВЕТА` на полученный `request_id`:

```bash
curl "http://localhost:8000/cves/ID_ИЗ_ОТВЕТА" | docker compose --env-file .env.local exec -T cve-service python -m json.tool
```

Посмотреть политику CodeScoring:

```bash
curl "http://localhost:8081/api/policies/1/" -H "Authorization: Token test-token" | docker compose --env-file .env.local exec -T cve-service python -m json.tool
```

### Windows PowerShell

Отправить список:

```powershell
curl.exe --% http://localhost:8000/cves -H "Content-Type: application/json" -d "{\"cves\":[\"CVE-2026-40894\",\"CVE-2026-1234567\",\"CVE-2099-9999999\"]}"
```

Получить результат. Замени `ID_ИЗ_ОТВЕТА` на полученный `request_id`:

```powershell
curl.exe "http://localhost:8000/cves/ID_ИЗ_ОТВЕТА" | ConvertFrom-Json | ConvertTo-Json -Depth 100
```

Посмотреть политику CodeScoring:

```powershell
curl.exe "http://localhost:8081/api/policies/1/" -H "Authorization: Token test-token" | ConvertFrom-Json | ConvertTo-Json -Depth 100
```

### Что должно получиться

Первый запрос вернёт `message: "accepted"` и `request_id`
Запрос чтения можно повторять. Дождись:

- `status: "ready"`;
- `policy_status: "updated"`;
- `defectdojo.status: "checked"`.

В `alert.cves`:

| CVE | Ожидаемый результат |
|---|---|
| `CVE-2026-40894` | `example/orders-api`, компонент `opentelemetry.api@1.9.0`, `severity: "medium"`, `alert_priority: "high"` |
| `CVE-2026-1234567` | `example/reports-api`, компонент `requests@2.31.0`, `alert_priority: "normal"` |
| `CVE-2099-9999999` | `matches: []`, `lookup_status: "unconfirmed"` |

Общий `lookup_status: "partial"` для этого списка ожидаем: по третьей CVE сведений нет
В `conditions.children[0].value.items` политики должны появиться все три отправленные CVE,
а исходные CVE остаться. У тестовой политики `is_active: false` и `is_blocks_build: false`:
этот прогон проверяет обновление списка

## 4. Посмотреть данные ДД

У мока нет интерфейса настоящего DefectDojo. Данные доступны через API

macOS/Linux:

```bash
curl "http://localhost:8083/api/v2/products/?name_exact=example/orders-api" -H "Authorization: Token dojo-test-token" | docker compose --env-file .env.local exec -T cve-service python -m json.tool
curl "http://localhost:8083/api/v2/endpoints/?product=100" -H "Authorization: Token dojo-test-token" | docker compose --env-file .env.local exec -T cve-service python -m json.tool
```

Windows PowerShell:

```powershell
curl.exe "http://localhost:8083/api/v2/products/?name_exact=example/orders-api" -H "Authorization: Token dojo-test-token" | ConvertFrom-Json | ConvertTo-Json -Depth 100
curl.exe "http://localhost:8083/api/v2/endpoints/?product=100" -H "Authorization: Token dojo-test-token" | ConvertFrom-Json | ConvertTo-Json -Depth 100
```

У `example/orders-api` поле `EXTERNAL=FALSE`, но есть домены `api.goldapple.ru`
и `plaid-orders.goldapple.kz`. Они дают повышенный приоритет алерту этого проекта

## 5. Посмотреть заявку в Redis и логи

Выполни команды из папки проекта, подставив свой ID:

```bash
docker compose --env-file .env.local exec -T redis redis-cli HGET cve:request:ID_ИЗ_ОТВЕТА status
docker compose --env-file .env.local logs --tail=100 worker beat cve-service
```

Первая команда должна показать `ready` после завершения обработки
Если результат долго не готов, логи покажут этап и ошибку

## 6. Проверить обработку после остановки worker

Останови worker:

```bash
docker compose --env-file .env.local stop worker
```

Отправь новый список командой из шага 3. API вернёт `accepted` с новым ID;
при чтении этой заявки будет `status: "pending"`

Запусти worker снова:

```bash
docker compose --env-file .env.local --profile mock --profile dojo-mock up -d worker beat
```

Повторяй чтение нового ID до `ready` и `defectdojo.status: "checked"`

## 7. Остановить или сбросить стенд

Остановить контейнеры, сохранив заявки Redis:

```bash
docker compose --env-file .env.local --profile mock --profile dojo-mock down
```

Полный сброс тестовых данных. Команда удалит Redis-volume этого Compose-проекта
со всеми сохранёнными заявками:

```bash
docker compose --env-file .env.local --profile mock --profile dojo-mock down --volumes
```