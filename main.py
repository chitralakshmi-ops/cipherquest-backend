from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers import investigations

app = FastAPI(title="CipherQuest API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8080"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(investigations.router)
app.include_router(investigations.public_router)


@app.get("/health")
def health():
    return {"status": "ok"}
