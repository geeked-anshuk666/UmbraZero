"""Ingestion endpoint for shadow API detections."""
from fastapi import APIRouter, BackgroundTasks, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.database import get_db
from app.models.models import Endpoint, Incident
from app.services.orchestration import run_pipeline
from app.schemas.schemas import IngestPayload, IngestResponse
import uuid

from app.core.limiter import limiter

router = APIRouter()

@router.post("/ingest", response_model=IngestResponse)
@limiter.limit("100/minute")
async def ingest_threat(payload: IngestPayload, request: Request, background_tasks: BackgroundTasks, db: AsyncSession = Depends(get_db)):
    print(f"DEBUG: ingest_threat called with {payload}")
    # Simply process the first log for now as per current architecture
    entry = payload.logs[0]
    path = entry.path
    method = entry.method

    # 1. Register/Find Endpoint
    from sqlalchemy import select
    result = await db.execute(select(Endpoint).where(Endpoint.path == path, Endpoint.method == method))
    endpoint = result.scalars().first()
    
    if not endpoint:
        endpoint = Endpoint(path=path, method=method, is_shadow=True)
        db.add(endpoint)
        await db.commit()
        await db.refresh(endpoint)

    # 2. Create Incident
    incident = Incident(endpoint_id=endpoint.id, status="DETECTED")
    db.add(incident)
    await db.commit()
    await db.refresh(incident)

    # 3. Trigger AI Pipeline in background
    background_tasks.add_task(run_pipeline, incident.id, method, path)

    return {
        "status": "ASOC_ACTIVATED",
        "incident_id": incident.id,
        "message": f"Autonomous remediation triggered for {method} {path}"
    }

@router.post("/demo")
@limiter.limit("100/minute")
async def fire_demo_attack(request: Request, background_tasks: BackgroundTasks, db: AsyncSession = Depends(get_db), count: int = 1):
    """Simulates multiple shadow API detections for demo purposes."""
    demo_paths = [
        # 5 "Shadow" / Malicious / Vulnerable endpoints
        {"path": "/api/v1/debug/dump_config", "method": "GET", "shadow": True},
        {"path": "/v2/internal/admin_bypass", "method": "POST", "shadow": True},
        {"path": "/ghost/api/user_export", "method": "GET", "shadow": True},
        {"path": "/internal/v1/user_credentials", "method": "GET", "shadow": True},
        {"path": "/admin/shell/access", "method": "POST", "shadow": True},

        # 25 "Healthy" / Standard / False-Positive-Test endpoints
        {"path": "/api/v1/health", "method": "GET", "shadow": False},
        {"path": "/api/v1/products/featured", "method": "GET", "shadow": False},
        {"path": "/api/v1/users/profile", "method": "GET", "shadow": False},
        {"path": "/api/v1/users/settings", "method": "PUT", "shadow": False},
        {"path": "/api/v1/cart/items", "method": "GET", "shadow": False},
        {"path": "/api/v1/cart/add", "method": "POST", "shadow": False},
        {"path": "/api/v1/cart/checkout", "method": "POST", "shadow": False},
        {"path": "/api/v1/auth/login", "method": "POST", "shadow": False},
        {"path": "/api/v1/auth/logout", "method": "POST", "shadow": False},
        {"path": "/api/v1/auth/refresh", "method": "POST", "shadow": False},
        {"path": "/api/v1/blog/posts", "method": "GET", "shadow": False},
        {"path": "/api/v1/blog/comments", "method": "GET", "shadow": False},
        {"path": "/api/v1/blog/likes", "method": "POST", "shadow": False},
        {"path": "/api/v1/notifications/unread", "method": "GET", "shadow": False},
        {"path": "/api/v1/notifications/mark_read", "method": "PUT", "shadow": False},
        {"path": "/api/v1/search", "method": "GET", "shadow": False},
        {"path": "/api/v1/categories", "method": "GET", "shadow": False},
        {"path": "/api/v1/tags/popular", "method": "GET", "shadow": False},
        {"path": "/api/v1/support/tickets", "method": "GET", "shadow": False},
        {"path": "/api/v1/support/tickets/new", "method": "POST", "shadow": False},
        {"path": "/api/v1/leaderboard", "method": "GET", "shadow": False},
        {"path": "/api/v1/events/upcoming", "method": "GET", "shadow": False},
        {"path": "/api/v1/recommendations", "method": "GET", "shadow": False},
        {"path": "/api/v1/metrics/public", "method": "GET", "shadow": False},
        {"path": "/api/v1/newsletter/subscribe", "method": "POST", "shadow": False}
    ]
    import random
    import uuid
    
    results = []
    # Use sample instead of random.choice to avoid duplicates in small batches
    selected_picks = random.sample(demo_paths, k=min(count, len(demo_paths)))
    
    for pick in selected_picks:
        path = str(pick["path"])
        method = str(pick["method"])
        is_shadow_val = bool(pick.get("shadow", True))

        from sqlalchemy import select
        result = await db.execute(select(Endpoint).where(Endpoint.path == path, Endpoint.method == method))
        endpoint = result.scalars().first()
        
        if not endpoint:
            endpoint = Endpoint(path=path, method=method, is_shadow=is_shadow_val)
            db.add(endpoint)
            await db.commit()
            await db.refresh(endpoint)

        incident = Incident(endpoint_id=endpoint.id, status="DETECTED")
        db.add(incident)
        await db.commit()
        await db.refresh(incident)

        background_tasks.add_task(run_pipeline, incident.id, method, path)
        results.append({"incident_id": incident.id, "path": path, "method": method})

    return {
        "status": "DEMO_ENGAGED",
        "count": len(results),
        "results": results
    }
