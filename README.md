# CVE Service

Сервис принимает списки CVE, последовательно обновляет блок-политику CodeScoring и отправляет в Mattermost алерты по новым CVE. FastAPI и Celery worker передают задачи через Redis. Redis хранит очередь, а поиск и отправка выполняются отдельными задачами

[Как заявка проходит от POST до Mattermost](docs/service.md)

## Рабочий запуск через Docker

При обновлении действующего стенда сначала обработай старую очередь и останови прежние worker и Beat. [Порядок перехода](docs/redis.md#переход-со-старой-версии)

Из `.env.example` создай `.env`. Укажи адрес Redis, настройки CodeScoring и, при необходимости, DefectDojo и Mattermost. Рабочие токены и webhook передаются через окружение

```bash
docker compose --env-file .env --profile worker up -d --build cve-service redis worker
```

При использовании существующего Redis задай `REDIS_URL` с его адресом и запускай API и worker в конфигурации с этим брокером. В Compose предусмотрен локальный контейнер Redis

- [Настройки CodeScoring](docs/codescoring.md)
- [Настройки DefectDojo](docs/defectdojo.md)
- [Настройки Mattermost](docs/mattermost.md)
- [Переход со старой очереди и очистка старых ключей](docs/redis.md)

## Kubernetes и Argo CD

API и worker запускаются из одного образа. Они могут работать в разных Pod, если оба видят один и тот же брокер по `REDIS_URL`. Redis разворачивается отдельно либо используется существующий. Worker для одной блок-политики должен работать в одном экземпляре с `--concurrency=1`. Для обновления его Deployment подходит стратегия `Recreate`, чтобы старый и новый worker не меняли политику одновременно

- API запускается командой образа. Service или Ingress направляет запросы на порт `8000`
- Worker запускается командой `celery -A service.celery_app:app worker --loglevel=INFO --concurrency=1`
- `REDIS_URL` задается обоим контейнерам. Учетные данные CodeScoring, DefectDojo и Mattermost получает worker через Secret
- Argo CD синхронизирует манифесты Deployment, Service и ссылки на конфигурацию из Git. Политики доступа и адрес Redis берутся из настроек целевого кластера. [Документация Argo CD](https://argo-cd.readthedocs.io/en/stable/)

## Локальная проверка на моках

Создай `.env.local` в папке проекта

```dotenv
REDIS_URL=redis://redis:6379/0
CODESCORING_URL=http://mock-codescoring:8081
CODESCORING_TOKEN=test-token
CODESCORING_POLICY_ID=1
CODESCORING_CVE_LIST_PATH=/children/0/value/items
CVE_RECORD_URL=http://mock-codescoring:8081
GITHUB_ADVISORY_URL=http://mock-codescoring:8081
OSV_URL=http://mock-codescoring:8081
DEFECTDOJO_ENABLED=true
DEFECTDOJO_URL=http://mock-defectdojo:8083
DEFECTDOJO_TOKEN=dojo-test-token
MATTERMOST_WEBHOOK_URL=http://mock-mattermost:8085/hooks/test-hook
MATTERMOST_CHANNEL=cve-alerts
```

Стек запускается в отдельном Compose-проекте `cve-local`. HTTP-порты для локального прогона — `8000`, `8081`, `8083` и `8085`

```bash
docker compose -p cve-local --env-file .env.local --profile mock --profile dojo-mock --profile mattermost-mock up -d --build --wait
```

### Отправка запроса

macOS или Linux

```bash
curl --fail http://localhost:8000/cves -H 'Content-Type: application/json' -d '{"cves":["CVE-2026-40894","CVE-2099-9999999"]}'
```

Windows PowerShell

```powershell
Invoke-RestMethod -Uri http://localhost:8000/cves -Method Post -ContentType 'application/json' -Body '{"cves":["CVE-2026-40894","CVE-2099-9999999"]}'
```

На чистом тестовом стенде POST возвращает `accepted` и `request_id`. Worker добавляет обе CVE в политику и отправляет два сообщения. В сообщении для `CVE-2026-40894` будет проект `example/orders-api` и повышенный приоритет. Для `CVE-2099-9999999` будет указан результат без совпадений

- [Swagger](http://localhost:8000/docs)
- [Сообщения тестового Mattermost](http://localhost:8085/messages)

Журнал worker показывает ID задачи и этапы обработки

```bash
docker compose -p cve-local --env-file .env.local logs --tail=100 worker
```

Повтори тот же POST. Вернется новый ID задачи, а число сообщений в Mattermost останется прежним: обе CVE уже есть в политике. Проверить список политики можно командой `curl` или `curl.exe`

```bash
curl --fail -H "Authorization: Token test-token" http://localhost:8081/api/policies/1/
```

Остановить тестовый стенд можно через `down`. Redis-volume при этом сохраняется

```bash
docker compose -p cve-local --env-file .env.local --profile mock --profile dojo-mock --profile mattermost-mock down
```
