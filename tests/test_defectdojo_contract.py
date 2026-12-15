import asyncio
import json
from pathlib import Path
import httpx
from dev.mock_defectdojo import create_mock_app
from service.defectdojo import DefectDojoClient


CONTRACT = json.loads((Path(__file__).with_name("fixtures") / "defectdojo-v2-contract.json").read_text())


def test_real_client_and_mock_use_only_documented_read_only_operations_and_filters():
    async def scenario():
        app = create_mock_app()
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}) as http:
            client = DefectDojoClient(http)
            product = await client.find_product("example/orders-api")
            await client.get_endpoints(product["id"])
        assert len(app.state.requests) == 2
        for method, path, params in app.state.requests:
            assert method == "GET"
            operation = CONTRACT["paths"][path]["get"]
            assert set(params) == {parameter["name"] for parameter in operation["parameters"]}
        product_schema = CONTRACT["components"]["schemas"]["Product"]
        for product in app.state.products.values():
            assert set(product_schema["required"]) <= product.keys() <= product_schema["properties"].keys()
            assert isinstance(product["product_meta"], list)
            for field in product["product_meta"]:
                assert set(field) == {"name", "value"}
                assert isinstance(field["name"], str) and isinstance(field["value"], str)
        schema = CONTRACT["components"]["schemas"]["V3EndpointCompatible"]
        for row in app.state.endpoints.values():
            assert set(schema["required"]) <= row.keys() <= schema["properties"].keys()
            for name, value in row.items():
                field = schema["properties"][name]
                if value is None:
                    assert field.get("nullable") is True
                elif field["type"] == "integer":
                    assert type(value) is int
                elif field["type"] == "string":
                    assert isinstance(value, str)
                elif field["type"] == "array":
                    assert isinstance(value, list)
                if "enum" in field:
                    assert value in field["enum"]
    asyncio.run(scenario())
