import logging
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException

from app.auth import get_current_user
from app.db import supabase
from app.orchestrator import run_investigation
from app.ratelimit import RateLimiter
from app.schemas import InvestigationRequest

log = logging.getLogger("cipherquest")
limiter = RateLimiter(max_calls=5, window_seconds=600)

router = APIRouter(prefix="/investigations", tags=["investigations"])
public_router = APIRouter(prefix="/reports", tags=["reports"])


def make_code() -> str:
    year = datetime.now(timezone.utc).year
    return f"CQ-{year}-{secrets.token_hex(6).upper()}"


def process_investigation(inv_id: str, url: str) -> None:
    counter = {"n": 0}

    def on_event(time_str: str, text: str) -> None:
        counter["n"] += 1
        try:
            supabase.table("timeline_events").insert({
                "investigation_id": inv_id,
                "event_time": time_str,
                "description": text,
                "sort_order": counter["n"],
            }).execute()
        except Exception as e:
            log.warning("timeline write failed: %s", type(e).__name__)

    try:
        outcome = run_investigation(url, on_event)
        results = outcome["results"]
        a = outcome["assessment"]

        evidence_rows = []
        order = 0
        for r in results:
            for f in r.findings:
                order += 1
                evidence_rows.append({
                    "investigation_id": inv_id,
                    "severity": f.severity,
                    "title": f.title,
                    "body": f.body,
                    "why_it_matters": f.why_it_matters,
                    "sort_order": order,
                })

        intel_rows = []
        order = 0
        for r in results:
            for key, value in r.data.items():
                order += 1
                intel_rows.append({
                    "investigation_id": inv_id,
                    "module": r.module,
                    "key": key,
                    "value": str(value),
                    "sort_order": order,
                })

        if evidence_rows:
            supabase.table("evidence_items").insert(evidence_rows).execute()
        if intel_rows:
            supabase.table("intelligence_data").insert(intel_rows).execute()

        # Status flips to complete last, so "complete" means everything is saved.
        supabase.table("investigations").update({
            "status": "complete",
            "risk_level": a["risk_level"],
            "confidence": a["confidence"],
            "significant_indicators": a["significant_indicators"],
            "conclusion": a["conclusion"],
        }).eq("id", inv_id).execute()
    except Exception as e:
        log.warning("investigation failed: %s", type(e).__name__)
        try:
            supabase.table("investigations").update({"status": "failed"}).eq("id", inv_id).execute()
        except Exception as e2:
            log.warning("could not mark investigation failed: %s", type(e2).__name__)


def build_report(inv: dict) -> dict:
    inv_id = inv["id"]
    evidence = (
        supabase.table("evidence_items").select("*")
        .eq("investigation_id", inv_id).order("sort_order").execute().data
    )
    timeline = (
        supabase.table("timeline_events").select("*")
        .eq("investigation_id", inv_id).order("sort_order").execute().data
    )
    intel = (
        supabase.table("intelligence_data").select("*")
        .eq("investigation_id", inv_id).order("sort_order").execute().data
    )

    groups = {"High": [], "Medium": [], "Low": []}
    for e in evidence:
        groups.setdefault(e["severity"], []).append({
            "title": e["title"],
            "body": e["body"],
            "why_it_matters": e["why_it_matters"],
        })

    modules = {}
    for row in intel:
        modules.setdefault(row["module"], []).append({"key": row["key"], "value": row["value"]})

    return {
        "investigation_code": inv["investigation_code"],
        "target_url": inv["target_url"],
        "status": inv["status"],
        "risk_level": inv["risk_level"],
        "confidence": inv["confidence"],
        "significant_indicators": inv["significant_indicators"],
        "conclusion": inv["conclusion"],
        "created_at": inv["created_at"],
        "evidence": groups,
        "timeline": [{"time": t["event_time"], "description": t["description"]} for t in timeline],
        "intelligence": modules,
    }


@router.post("")
def create_investigation(
    body: InvestigationRequest,
    background: BackgroundTasks,
    user=Depends(get_current_user),
):
    url = body.url.strip()
    if not url.lower().startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="URL must start with http:// or https://")
    if len(url) > 2000:
        raise HTTPException(status_code=400, detail="URL is too long")
    limiter.check(user.id)
    row = {
        "investigation_code": make_code(),
        "owner_id": user.id,
        "target_url": url,
        "status": "running",
    }
    saved = supabase.table("investigations").insert(row).execute().data[0]
    background.add_task(process_investigation, saved["id"], url)
    return {
        "id": saved["id"],
        "investigation_code": saved["investigation_code"],
        "status": saved["status"],
    }


@router.get("/{code}")
def get_investigation(code: str, user=Depends(get_current_user)):
    res = (
        supabase.table("investigations").select("*")
        .eq("investigation_code", code).eq("owner_id", user.id).limit(1).execute()
    )
    if not res.data:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return build_report(res.data[0])


@public_router.get("/{code}")
def get_public_report(code: str):
    res = (
        supabase.table("investigations").select("*")
        .eq("investigation_code", code).limit(1).execute()
    )
    if not res.data:
        raise HTTPException(status_code=404, detail="Report not found")
    return build_report(res.data[0])
