import asyncio
import json
import os
import sys
import httpx
from service.codescoring import CodeScoringError, create_codescoring_client


async def check_policy(url: str, token: str, policy_id: int) -> dict:
    async with create_codescoring_client(url, token, policy_id) as client:
        policy = await client.get_policy()
    return {
        "message": "policy_read_successfully",
        "policy_id": policy["pk"],
        "is_active": policy.get("is_active"),
        "is_blocks_build": policy.get("is_blocks_build"),
    }

def main() -> int:
    try:
        url = os.environ["CODESCORING_URL"]
        token = os.environ["CODESCORING_TOKEN"]
        policy_id = int(os.environ["CODESCORING_POLICY_ID"])
        result = asyncio.run(check_policy(url, token, policy_id))
    except KeyError as exc:
        print(f"Missing environment variable: {exc.args[0]}", file=sys.stderr)
        return 1
    except httpx.HTTPStatusError as exc:
        print(f"Policy read failed: HTTP {exc.response.status_code}", file=sys.stderr)
        return 1
    except (httpx.HTTPError, CodeScoringError, ValueError) as exc:
        print(f"Policy read failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
