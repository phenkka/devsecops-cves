import json
from datetime import datetime, timezone
from uuid import uuid4
from redis.asyncio import Redis
from service.schemas import AlertData, CveList, DefectDojoEnrichment, MattermostDelivery, RequestResult, RequestStatus
from service.funcs.utils.leases import LeaseLost, RedisLease


PENDING_REQUESTS_KEY = "cve:pending"
RECHECK_REQUESTS_KEY = "cve:recheck"
DEFECTDOJO_PENDING_KEY = "cve:defectdojo:pending"
MATTERMOST_PENDING_KEY = "cve:mattermost:pending"

REQUEUE_DUE_SCRIPT = """
local due = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, 100)
local count = 0
for _, key in ipairs(due) do
    if redis.call('EXISTS', key) == 0 then
        redis.call('ZREM', KEYS[1], key)
    elseif redis.call('EXISTS', key .. ':lock') == 0
        and redis.call('SISMEMBER', KEYS[2], key) == 0
        and redis.call('HGET', key, 'status') == 'ready' then
        redis.call('HSET', key, 'recheck_requested', '1', 'recheck_done', '[]')
        redis.call('SADD', KEYS[2], key)
        redis.call('ZREM', KEYS[1], key)
        count = count + 1
    end
end
return count
"""

OWNERSHIP_GUARD = """
if redis.call('GET', KEYS[1]) ~= ARGV[1]
    or redis.call('GET', KEYS[2]) ~= ARGV[2] then
    return 0
end
"""
WRITE_FIELDS = """
if redis.call('EXISTS', KEYS[3]) == 0 then return 0 end
local fields = cjson.decode(ARGV[3])
for field, value in pairs(fields) do
    redis.call('HSET', KEYS[3], field, value)
end
"""
UPDATE_REQUEST_SCRIPT = OWNERSHIP_GUARD + WRITE_FIELDS + "return 1"
COMPLETE_REQUEST_BODY = """
if ARGV[4] ~= '' then
    redis.call('ZADD', KEYS[5], ARGV[4], KEYS[3])
else
    redis.call('ZREM', KEYS[5], KEYS[3])
end
redis.call('SREM', KEYS[4], KEYS[3])
"""
COMPLETE_REQUEST_SCRIPT = OWNERSHIP_GUARD + WRITE_FIELDS + COMPLETE_REQUEST_BODY + """
if ARGV[5] and ARGV[5] ~= '' then
    redis.call('ZADD', KEYS[6], ARGV[5], KEYS[3])
end
if ARGV[6] and ARGV[6] ~= '' then
    redis.call('ZADD', KEYS[7], ARGV[6], KEYS[3])
end
return 1
"""
FINISH_PENDING_SCRIPT = OWNERSHIP_GUARD + WRITE_FIELDS + """
if ARGV[4] ~= '' then
    redis.call('ZADD', KEYS[6], ARGV[4], KEYS[3])
else
    redis.call('ZREM', KEYS[6], KEYS[3])
end
return 1
"""
ACK_MISSING_PENDING_SCRIPT = OWNERSHIP_GUARD + """
if redis.call('EXISTS', KEYS[3]) ~= 0 then return 0 end
redis.call('ZREM', KEYS[6], KEYS[3])
return 1
"""
ACKNOWLEDGE_REQUEST_SCRIPT = OWNERSHIP_GUARD + """
if ARGV[3] == 'missing' then
    if redis.call('EXISTS', KEYS[3]) ~= 0 then return 0 end
    redis.call('ZREM', KEYS[5], KEYS[3])
else
    if redis.call('HGET', KEYS[3], 'status') ~= 'ready'
        or redis.call('HGET', KEYS[3], 'recheck_requested') == '1' then
        return 0
    end
end
redis.call('SREM', KEYS[4], KEYS[3])
return 1
"""

class RequestStore:
    def __init__(self, claim: RedisLease, policy: RedisLease, key: str):
        self.claim = claim
        self.policy = policy
        self.key = key

    async def ensure_owned(self) -> None:
        await self.claim.ensure_owned()
        await self.policy.ensure_owned()

    async def _run(self, script: str, *args, extra_keys: tuple = ()) -> None:
        if self.claim.lost or self.policy.lost:
            raise LeaseLost("Request lease was lost")
        keys = [self.claim.name, self.policy.name, self.key,
                PENDING_REQUESTS_KEY, RECHECK_REQUESTS_KEY, *extra_keys]
        result = await self.claim.redis.eval(script, len(keys), *keys, self.claim.token, self.policy.token, *args)
        if result != 1:
            raise LeaseLost("Request ownership was lost or the record changed")

    async def update(self, fields: dict) -> None:
        await self._run(UPDATE_REQUEST_SCRIPT, json.dumps(fields, ensure_ascii=False))

    async def complete(
        self, fields: dict, next_check: datetime | None,
        defectdojo_at: datetime | None = None, mattermost_at: datetime | None = None,
    ) -> None:
        args = [json.dumps(fields, ensure_ascii=False), str(next_check.timestamp()) if next_check else ""]
        extra_keys = ()
        if defectdojo_at is not None or mattermost_at is not None:
            args.extend([
                str(defectdojo_at.timestamp()) if defectdojo_at else "",
                str(mattermost_at.timestamp()) if mattermost_at else "",
            ])
            extra_keys = (DEFECTDOJO_PENDING_KEY, MATTERMOST_PENDING_KEY)
        await self._run(COMPLETE_REQUEST_SCRIPT, *args, extra_keys=extra_keys)

    async def finish_defectdojo(self, fields: dict, retry_at: datetime | None, missing: bool = False) -> None:
        await self.finish_pending(DEFECTDOJO_PENDING_KEY, fields, retry_at, missing)

    async def finish_pending(
        self, pending_key: str, fields: dict, retry_at: datetime | None, missing: bool = False,
    ) -> None:
        if missing:
            await self._run(ACK_MISSING_PENDING_SCRIPT, extra_keys=(pending_key,))
        else:
            await self._run(FINISH_PENDING_SCRIPT, json.dumps(fields, ensure_ascii=False),
                            str(retry_at.timestamp()) if retry_at else "", extra_keys=(pending_key,))

    async def acknowledge(self, missing: bool = False) -> None:
        await self._run(ACKNOWLEDGE_REQUEST_SCRIPT, "missing" if missing else "ready")

async def requeue_due_requests(client: Redis) -> int:
    return await client.eval(
        REQUEUE_DUE_SCRIPT, 2, RECHECK_REQUESTS_KEY, PENDING_REQUESTS_KEY,
        datetime.now(timezone.utc).timestamp(),
    )

async def save_cve_request(client: Redis, payload: CveList) -> str:
    request_id = str(uuid4())
    key = f"cve:request:{request_id}"
    now = datetime.now(timezone.utc).isoformat()
    fields = {
        "id": request_id,
        "cves": json.dumps(payload.cves),
        "status": RequestStatus.PENDING,
        "created_at": now,
        "updated_at": now,
        "last_error": "",
        "failed_stage": "",
        "policy_status": "pending",
        "lookup_status": "pending",
        "revision": "0",
    }

    async with client.pipeline(transaction=True) as pipe:
        pipe.hset(key, mapping=fields)
        pipe.sadd(PENDING_REQUESTS_KEY, key)
        await pipe.execute()

    return request_id

async def get_cve_request(client: Redis, request_id: str) -> RequestResult | None:
    fields = await client.hgetall(f"cve:request:{request_id}")
    if not fields:
        return None
    if fields["id"] != request_id:
        raise ValueError("Stored request ID does not match the key")
    alert = AlertData.model_validate_json(fields["alert"]) if fields.get("alert") else None
    if fields["status"] == RequestStatus.READY and alert is None:
        raise ValueError("Ready request has no alert data")
    if alert is not None and str(alert.request_id) != request_id:
        raise ValueError("Stored alert belongs to a different request")
    return RequestResult(
        request_id=fields["id"],
        cves=json.loads(fields["cves"]),
        status=fields["status"],
        created_at=fields["created_at"],
        updated_at=fields.get("updated_at"),
        completed_at=fields.get("completed_at"),
        last_error=fields.get("last_error") or None,
        failed_stage=fields.get("failed_stage") or None,
        alert=alert,
        defectdojo=DefectDojoEnrichment.model_validate_json(fields["defectdojo_endpoints"]) if fields.get("defectdojo_endpoints") else None,
        mattermost=MattermostDelivery.model_validate_json(fields["mattermost"]) if fields.get("mattermost") else None,
        policy_status=fields.get("policy_status", "updated" if alert else "pending"),
        lookup_status=fields.get("lookup_status", "pending"),
        next_check_at=fields.get("next_check_at") or None,
        revision=int(fields.get("revision", str(alert.revision if alert else 0))),
    )
