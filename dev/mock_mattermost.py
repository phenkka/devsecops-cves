from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field


class WebhookMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1)
    channel: str | None = None


def create_mock_app() -> FastAPI:
    app = FastAPI(title="Local Mattermost incoming webhook mock")
    app.state.messages = []
    app.state.failures = 0

    @app.post("/hooks/test-hook", response_class=PlainTextResponse)
    def receive_message(payload: WebhookMessage):
        if app.state.failures:
            app.state.failures -= 1
            return PlainTextResponse("synthetic webhook outage", status_code=503)
        app.state.messages.append(payload.model_dump(exclude_none=True))
        return "ok"

    @app.get("/messages")
    def messages():
        return app.state.messages

    return app


app = create_mock_app()
