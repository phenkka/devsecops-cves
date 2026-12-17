import os
from celery import Celery


def interval(name: str, default: str) -> float:
    value = float(os.getenv(name, default))
    if not 0 < value <= 86400:
        raise ValueError(f"{name} must be between 0 and 86400 seconds")
    return value


app = Celery(
    "cves", broker=os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"),
    include=["service.tasks"],
)
app.conf.update(
    task_default_queue="cves",
    task_serializer="json",
    accept_content=["json"],
    task_ignore_result=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    task_publish_retry=False,
    worker_prefetch_multiplier=1,
    broker_connection_retry_on_startup=True,
    broker_connection_timeout=3,
    broker_transport_options={
        "global_keyprefix": "cve:celery:",
        "socket_connect_timeout": 3, "socket_timeout": 3,
        "visibility_timeout": 3600,
    },
    timezone="UTC",
    beat_schedule={
        "dispatch-due-requests": {
            "task": "service.tasks.dispatch_due_requests",
            "schedule": interval("CELERY_BEAT_INTERVAL", "60"),
        },
    },
)
