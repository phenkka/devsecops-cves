from copy import deepcopy
from typing import Awaitable, Callable
from service.codescoring import CodeScoringClient


async def add_cves(
    client: CodeScoringClient, cves: list[str],
    ensure_owned: Callable[[], Awaitable[None]] | None = None,
) -> None:
    if ensure_owned:
        await ensure_owned()
    policy = await client.get_policy()
    conditions = deepcopy(policy["conditions"])
    previous = client.get_cve_list(conditions)
    merged = list(dict.fromkeys([*previous, *cves]))
    if merged == previous:
        return

    previous[:] = merged
    if ensure_owned:
        await ensure_owned()
    await client.update_conditions(conditions)
