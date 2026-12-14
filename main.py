from fastapi import FastAPI
from service.redis_client import lifespan
from service.routes.receive import router as cves_router
from service.routes.results import router as results_router
from service.routes.inventory import router as inventory_router


app = FastAPI(title="CVEs Service", lifespan=lifespan)
app.include_router(cves_router)
app.include_router(results_router)
app.include_router(inventory_router)
