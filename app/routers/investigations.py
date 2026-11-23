import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException

from app.auth import get_current_user
from app.db import supabase
from app.orchestrator import run_investigation
from app.schemas import InvestigationRequest

router = APIRouter(prefix="/investigations", tags=["investigations"])


def make_code() -> str:
    year = datetime.now(timezone.utc).year
    return f"CQ-{year}-{secrets.token_hex(4).upper()}"


@router.post("")
def create_investigation(body: InvestigationRequest, user=Depends(get_current_user)):
    url = body.url.strip()
    if not url.lower().startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="URL must start with http:// or https://")

    outcome = run_investigation(url)
    assessment = outcome["assessment"]

    row = {
        "investigation_code": make_code(),
        "owner_id": user.id,
        "target_url": url,
        "status": "complete",
        "risk_level": assessment["risk_level"],
        "confidence": assessment["confidence"],
        "significant_indicators": assessment["significant_indicators"],
        "conclusion": assessment["conclusion"],
    }
    saved = supabase.table("investigations").insert(row).execute().data[0]
    return {
        "id": saved["id"],
        "investigation_code": saved["investigation_code"],
        "status": saved["status"],
    }


@router.get("/{code}")
def get_investigation(code: str, user=Depends(get_current_user)):
    res = (
        supabase.table("investigations")
        .select("*")
        .eq("investigation_code", code)
        .eq("owner_id", user.id)
        .limit(1)
        .execute()
    )
    if not res.data:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return res.data[0]
