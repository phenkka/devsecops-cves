from copy import deepcopy
from typing import Annotated
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request


def require_token(authorization: Annotated[str | None, Header()] = None):
    if authorization != "Token dojo-test-token":
        raise HTTPException(401, "Invalid test token")


def create_mock_app():
    app = FastAPI(title="Local read-only DefectDojo v2 mock", dependencies=[Depends(require_token)])
    app.state.products = {
        100: {"id": 100, "name": "example/orders-api", "product_meta": [
            {"name": "EXTERNAL", "value": "FALSE"}, {"name": "INTERNAL", "value": "TRUE"},
            {"name": "DEPLOYED_REGIONS", "value": "RU,BY,KZ,AE,SA,QA"}]},
        200: {"id": 200, "name": "example/reports-api", "product_meta": [
            {"name": "EXTERNAL", "value": "FALSE"}, {"name": "DEPLOYED_REGIONS", "value": "RU"}]},
        300: {"id": 300, "name": "example/external-api", "product_meta": [
            {"name": "EXTERNAL", "value": "TRUE"}, {"name": "INTERNAL", "value": "TRUE"},
            {"name": "DEPLOYED_REGIONS", "value": "AE,SA,QA"}]},
    }
    app.state.endpoints = {
        1: {"id": 1, "product": 100, "host": "api.goldapple.ru", "protocol": "https", "port": 443,
            "path": "orders", "status": "Active", "location_id": 101, "userinfo": "", "query": "", "fragment": "",
            "tags": [], "active_finding_count": 0, "created": None, "updated": None},
        2: {"id": 2, "product": 100, "host": "plaid-orders.goldapple.kz", "protocol": "https", "port": 443,
            "path": "", "status": "Active", "location_id": 102, "userinfo": "", "query": "", "fragment": "",
            "tags": [], "active_finding_count": 0, "created": None, "updated": None},
        3: {"id": 3, "product": 200, "host": "reports.example.test", "protocol": "https", "port": 443,
            "path": "", "status": "Active", "location_id": 103, "userinfo": "", "query": "", "fragment": "",
            "tags": [], "active_finding_count": 0, "created": None, "updated": None},
    }
    app.state.requests = []

    @app.middleware("http")
    async def record(request: Request, call_next):
        app.state.requests.append((request.method, request.url.path, dict(request.query_params)))
        return await call_next(request)

    def paginate(rows, request: Request, limit: int, offset: int):
        return {"count": len(rows), "results": deepcopy(rows[offset:offset+limit]),
                "next": str(request.url.include_query_params(offset=offset+limit)) if offset+limit < len(rows) else None,
                "previous": None}

    @app.get("/api/v2/products/")
    def products(request: Request, name_exact: str | None = None, limit: int = Query(100, ge=1), offset: int = Query(0, ge=0)):
        rows = [row for row in app.state.products.values() if name_exact is None or row["name"] == name_exact]
        return paginate(rows, request, limit, offset)

    @app.get("/api/v2/endpoints/")
    def endpoints(request: Request, product: int | None = None, limit: int = Query(100, ge=1), offset: int = Query(0, ge=0)):
        rows = [row for row in app.state.endpoints.values() if product is None or row["product"] == product]
        return paginate(rows, request, limit, offset)

    return app


app = create_mock_app()
