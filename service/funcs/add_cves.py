from copy import deepcopy
from typing import Awaitable, Callable
from service.codescoring import CodeScoringClient


async def add_cves(
    client: CodeScoringClient, cves: list[str],
    save_existing: Callable[[list[str]], Awaitable[None]] | None = None,
) -> None:
    policy = await client.get_policy()
    conditions = deepcopy(policy["conditions"])
    previous = client.get_cve_list(conditions)
    if save_existing is not None:
        existing = set(previous)
        await save_existing([cve for cve in cves if cve in existing])
    merged = list(dict.fromkeys([*previous, *cves]))
    if merged == previous:
        return

    previous[:] = merged
    await client.update_conditions(conditions)
