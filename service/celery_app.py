import os
from math import ceil
from celery import Celery


QUEUE_PREFIX = "cve:broker:v2:"


def interval(name: str, default: str) -> float:
    value = float(os.getenv(name, default))
    if not 0 < value <= 86400:
        raise ValueError(f"{name} must be between 0 and 86400 seconds")
    return value


app = Celery(
    "cves", broker=os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"),
    include=["service.tasks"],
)
visibility_timeout = max(3600, 600 + ceil(max(
    interval("CELERY_RETRY_INTERVAL", "5"),
    interval("DEFECTDOJO_RETRY_INTERVAL", "60"),
    interval("MATTERMOST_RETRY_INTERVAL", "60"),
)))
app.conf.update(
    task_default_queue="cves",
    task_serializer="json",
    accept_content=["json"],
    task_ignore_result=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    broker_connection_retry_on_startup=True,
    broker_connection_timeout=3,
    broker_transport_options={
        "global_keyprefix": QUEUE_PREFIX,
        "socket_connect_timeout": 3,
        "socket_timeout": 3,
        "visibility_timeout": visibility_timeout,
    },
    timezone="UTC",
)
