import os

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

load_dotenv()

from app.routers import investigations  # noqa: E402

# Comma-separated list of website addresses allowed to call this API.
ORIGINS = [
    o.strip()
    for o in os.environ.get("ALLOWED_ORIGINS", "http://localhost:8080").split(",")
    if o.strip()
]

app = FastAPI(title="CipherQuest API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(investigations.router)
app.include_router(investigations.public_router)


@app.get("/health")
def health():
    return {"status": "ok"}
