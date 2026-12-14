import math
import os
from packageurl import PackageURL
from service.codescoring import CodeScoringClient, CodeScoringError
from service.schemas import InventoryComponent, InventoryResult


def get_inventory_timeout() -> float:
    value = float(os.getenv("INVENTORY_TIMEOUT", "300"))
    if not math.isfinite(value) or not 0 < value <= 3600:
        raise ValueError("INVENTORY_TIMEOUT must be positive and at most 3600 seconds")
    return value


def read_component(item: dict) -> InventoryComponent:
    name = item.get("name")
    language = item.get("language")
    if (
        not isinstance(name, str) or not name.strip()
        or not isinstance(language, dict)
        or not isinstance(language.get("pk"), str) or not language["pk"].strip()
    ):
        raise CodeScoringError("Inventory component has no name or technology")
    optional = {}
    for field in ("version", "purl"):
        value = item.get(field)
        if value is not None and not isinstance(value, str):
            raise CodeScoringError(f"Inventory component has an invalid {field}")
        optional[field] = value if value is not None and value.strip() else None
    if optional["purl"] is not None:
        try:
            PackageURL.from_string(optional["purl"])
        except (TypeError, ValueError) as exc:
            raise CodeScoringError("Inventory component has an invalid PURL") from exc
    return InventoryComponent(name=name, technology=language["pk"], **optional)


async def collect_inventory(client: CodeScoringClient) -> InventoryResult:
    components = {}
    # The filters are separate: project usage OR container usage, not AND.
    for usage in ("has_sca_occurrences", "has_container_image_occurrences"):
        async for item in client.iter_results("/api/dependencies/", {usage: "true"}):
            component = read_component(item)
            key = (component.name, component.version, component.purl, component.technology)
            components.setdefault(key, component)
    return InventoryResult(components=sorted(
        components.values(),
        key=lambda item: (item.technology, item.name, item.version or "", item.purl or ""),
    ))
