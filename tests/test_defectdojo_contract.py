"""Check the mock's supported request fields against the supplied API v2 contract."""
import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
from dev.mock_defectdojo import FindingCreate, create_mock_app
from service.defectdojo import DefectDojoClient
from test_defectdojo import TARGET, body


CONTRACT = json.loads((Path(__file__).with_name("fixtures") / "defectdojo-v2-contract.json").read_text())


def shape(schema, document):
    if "$ref" in schema:
        resolved = document
        for segment in schema["$ref"].removeprefix("#/").split("/"):
            resolved = resolved[segment]
        return shape(resolved, document)
    if "anyOf" in schema:
        return {"union": sorted((shape(option, document) for option in schema["anyOf"]), key=str)}
    if schema.get("nullable"):
        return {"union": sorted([shape({key: value for key, value in schema.items() if key != "nullable"}, document), {"type": "null"}], key=str)}
    result = {key: schema[key] for key in ["type", "minLength", "maxLength", "format"] if key in schema}
    if "properties" in schema:
        result["properties"] = {key: shape(value, document) for key, value in schema["properties"].items()}
        result["required"] = sorted(schema.get("required", []))
    if "items" in schema:
        result["items"] = shape(schema["items"], document)
    return result


def test_mock_request_constraints_match_documented_v2_subset():
    expected = CONTRACT["components"]["schemas"]["FindingCreateRequest"]
    actual = FindingCreate.model_json_schema()
    assert shape(actual, actual) == shape(expected, CONTRACT)


def test_same_production_client_sends_only_documented_methods_fields_and_filters():
    async def scenario():
        app = create_mock_app()
        requests = []
        async def record(request):
            requests.append(request)
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"},
                                     event_hooks={"request": [record]}) as http:
            client = DefectDojoClient(http)
            test_type = await client.validate_target(TARGET, "example/orders-api")
            finding_id = await client.upsert_finding(TARGET, body(), test_type, AsyncMock())
            await client.upsert_finding(TARGET, {**body(), "description": "Updated location"}, test_type, AsyncMock())
        for request in requests:
            path = request.url.path
            for identifier in [str(TARGET.test_id), str(TARGET.engagement_id), str(TARGET.product_id), str(finding_id)]:
                if path.endswith(f"/{identifier}/"):
                    path = path[:-len(identifier)-1] + "{id}/"
                    break
            operation = CONTRACT["paths"][path][request.method.lower()]
            assert request.headers["Authorization"] == "Token dojo-test-token"
            if request.method in {"POST", "PATCH"}:
                ref = operation["requestBody"]["content"]["application/json"]["schema"]["$ref"].split("/")[-1]
                schema = CONTRACT["components"]["schemas"][ref]
                payload = json.loads(request.content)
                assert set(schema.get("required", [])) <= payload.keys() <= schema["properties"].keys()
            if request.url.path == "/api/v2/findings/" and request.method == "GET":
                assert set(request.url.params) == {"test", "unique_id_from_tool", "limit", "offset"}
                assert set(request.url.params) <= {parameter["name"] for parameter in operation["parameters"]}
        assert [request.method for request in requests].count("POST") == 1
        assert [request.method for request in requests].count("PATCH") == 1
    asyncio.run(scenario())


def test_context_creation_models_match_documented_v2_subset():
    from dev.mock_defectdojo import TestCreate, TestTypeCreate
    for model, name in [(TestCreate, "TestCreateRequest"), (TestTypeCreate, "TestTypeCreateRequest")]:
        expected = CONTRACT["components"]["schemas"][name]
        actual = model.model_json_schema()
        assert shape(actual, actual) == shape(expected, CONTRACT)


def test_automatic_context_creation_uses_only_documented_operations_fields_and_query_parameters():
    async def scenario():
        app = create_mock_app()
        del app.state.tests[10000]
        del app.state.test_types[1]
        requests = []
        async def record(request):
            requests.append(request)
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}, event_hooks={"request": [record]}) as http:
            await DefectDojoClient(http).resolve_target("example/orders-api", AsyncMock())
        for request in requests:
            operation = CONTRACT["paths"][request.url.path][request.method.lower()]
            assert set(request.url.params) <= {parameter["name"] for parameter in operation["parameters"]}
            if request.method == "POST":
                ref = operation["requestBody"]["content"]["application/json"]["schema"]["$ref"].split("/")[-1]
                schema = CONTRACT["components"]["schemas"][ref]
                payload = json.loads(request.content)
                assert set(schema.get("required", [])) <= payload.keys() <= schema["properties"].keys()
        assert [request.url.path for request in requests if request.method == "POST"] == ["/api/v2/test_types/", "/api/v2/tests/"]
    asyncio.run(scenario())
