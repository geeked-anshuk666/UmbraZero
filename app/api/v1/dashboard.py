"""Dashboard UI and API endpoints for incidents."""
from fastapi import APIRouter, Request, Depends, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from sqlalchemy.orm import selectinload
from sse_starlette.sse import EventSourceResponse

from app.core.database import get_db
from app.core.limiter import limiter
from app.core.events import wait_for_event
from app.models.models import Incident, Endpoint, Mitigation
from app.schemas.schemas import IncidentOut

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")

@router.get("/", response_class=HTMLResponse)
async def landing(request: Request):
    """Serve the public landing page."""
    return templates.TemplateResponse("landing.html", {"request": request})

@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    """Serve the main ASOC dashboard."""
    return templates.TemplateResponse("index.html", {"request": request})


@router.get("/api/incidents", response_model=list[IncidentOut])
@limiter.limit("120/minute")
async def get_incidents(request: Request, db: AsyncSession = Depends(get_db)):
    """Fetch all non-dismissed incidents for the live feed."""
    result = await db.execute(
        select(Incident)
        .where(Incident.is_dismissed == False)
        .options(selectinload(Incident.endpoint), selectinload(Incident.mitigation))
        .order_by(Incident.id.desc())
    )
    incidents = result.scalars().all()
    return incidents


@router.post("/api/incidents/{incident_id}/dismiss")
@limiter.limit("30/minute")
async def dismiss_incident(incident_id: str, request: Request, db: AsyncSession = Depends(get_db)):
    """Soft-delete an incident from the live feed."""
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    incident = result.scalars().first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    incident.is_dismissed = True
    await db.commit()
    return {"status": "ok", "message": "Incident pruned from live feed"}


@router.post("/api/incidents/dismiss_processed")
@limiter.limit("5/minute")
async def dismiss_processed(request: Request, db: AsyncSession = Depends(get_db)):
    """Bulk prune all remediated or false positive incidents."""
    from sqlalchemy import update
    await db.execute(
        update(Incident)
        .where(Incident.status.in_(["REMEDIATED", "FALSE_POSITIVE"]))
        .values(is_dismissed=True)
    )
    await db.commit()
    return {"status": "ok", "message": "Processed incidents archived"}


@router.get("/events/{incident_id}")
async def incident_events(incident_id: str, request: Request):
    """SSE endpoint for real-time agent log streaming."""
    async def event_generator():
        while True:
            if await request.is_disconnected():
                break
            
            # Wait for any agent log event for this incident
            event = await wait_for_event(incident_id, timeout=15.0)
            if event:
                if "__DONE__" in event:
                    # Pipeline finished — signal frontend to fetch & load assets
                    yield {"event": "done", "data": "1"}
                    break
                yield {"event": "log", "data": event}
            else:
                yield {"event": "ping", "data": ""}

    return EventSourceResponse(event_generator())


@router.post("/api/incidents/clear")
@limiter.limit("1/minute")
async def clear_incidents(request: Request, db: AsyncSession = Depends(get_db)):
    """Wipes all threat data for a clean demo reset."""
    from sqlalchemy import delete
    await db.execute(delete(Mitigation))
    await db.execute(delete(Incident))
    await db.execute(delete(Endpoint))
    await db.commit()
    return {"status": "ok", "message": "All database tables cleared"}


@router.post("/api/incidents/{incident_id}/stop")
@limiter.limit("10/minute")
async def stop_incident(incident_id: str, request: Request, db: AsyncSession = Depends(get_db)):
    """Flags an incident as cancelled to stop the AI pipeline."""
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    incident = result.scalars().first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    incident.is_cancelled = True
    await db.commit()
    return {"status": "ok", "message": "Analysis cancellation requested"}


@router.post("/api/incidents/stop_all")
@limiter.limit("1/minute")
async def stop_all_incidents(request: Request, db: AsyncSession = Depends(get_db)):
    """Flags ALL active incidents as cancelled."""
    from sqlalchemy import update
    await db.execute(update(Incident).where(Incident.status.in_(["DETECTED", "ANALYZING"])).values(is_cancelled=True))
    await db.commit()
    return {"status": "ok", "message": "Global kill-switch activated. All analyses stopping..."}
