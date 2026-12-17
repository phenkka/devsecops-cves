from fastapi import FastAPI
from service.routes.receive import router as cves_router


app = FastAPI(title="CVEs Service")
app.include_router(cves_router)
