from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.db import models
from app.db.deps import get_db
from app.schemas.admin import Client, Incident, Rule, RuleUpdate
from app.services.quarantine_service import QuarantineService

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/clients", response_model=List[Client])
def list_clients(status: Optional[str] = None, db: Session = Depends(get_db)) -> List[Client]:
    query = db.query(models.ClientIdentity)
    if status:
        query = query.filter(models.ClientIdentity.status == status)
    return query.order_by(models.ClientIdentity.last_seen.desc()).all()


@router.get("/clients/{client_id}", response_model=Client)
def get_client(client_id: str, db: Session = Depends(get_db)) -> Client:
    client = db.get(models.ClientIdentity, client_id)
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")
    return client


@router.post("/clients/{client_id}/release", response_model=Client)
def release_client(client_id: str, db: Session = Depends(get_db)) -> Client:
    client = db.get(models.ClientIdentity, client_id)
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")
    QuarantineService(db).release_client(client)
    db.refresh(client)
    return client


@router.post("/clients/{client_id}/quarantine", response_model=Client)
def quarantine_client(client_id: str, reason: str, db: Session = Depends(get_db)) -> Client:
    client = db.get(models.ClientIdentity, client_id)
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")
    QuarantineService(db).quarantine_client(client, reason=reason, rule_id="manual")
    db.refresh(client)
    return client


@router.get("/incidents", response_model=List[Incident])
def list_incidents(
    client_id: Optional[str] = None,
    unresolved_only: bool = False,
    db: Session = Depends(get_db),
) -> List[Incident]:
    query = db.query(models.Incident)
    if client_id:
        query = query.filter(models.Incident.client_id == client_id)
    if unresolved_only:
        query = query.filter(models.Incident.resolved.is_(False))
    return query.order_by(models.Incident.timestamp.desc()).all()


@router.get("/incidents/export", response_class=PlainTextResponse)
def export_incidents(db: Session = Depends(get_db)) -> PlainTextResponse:
    rows = db.query(models.Incident).order_by(models.Incident.timestamp.desc()).all()
    header = "id,timestamp,client_id,rule_id,description,severity,resolved"
    lines = [header]
    for row in rows:
        severity = ""
        if row.detail and "Severity:" in row.detail:
            severity = row.detail.split("Severity:")[-1].strip()
        lines.append(
            ",".join(
                [
                    str(row.id),
                    row.timestamp.isoformat(),
                    row.client_id,
                    row.rule_id,
                    row.description.replace(",", " "),
                    severity,
                    str(row.resolved),
                ]
            )
        )
    csv_data = "\n".join(lines)
    return PlainTextResponse(content=csv_data, media_type="text/csv")


@router.post("/incidents/{incident_id}/resolve", response_model=Incident)
def resolve_incident(incident_id: int, db: Session = Depends(get_db)) -> Incident:
    incident = db.get(models.Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident.resolved = True
    db.commit()
    db.refresh(incident)
    return incident


@router.get("/rules", response_model=List[Rule])
def list_rules(db: Session = Depends(get_db)) -> List[Rule]:
    return db.query(models.DetectionRuleConfig).order_by(models.DetectionRuleConfig.rule_id).all()


@router.patch("/rules/{rule_id}", response_model=Rule)
def update_rule(rule_id: str, update: RuleUpdate, db: Session = Depends(get_db)) -> Rule:
    rule = db.get(models.DetectionRuleConfig, rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")

    payload = update.dict(exclude_unset=True)
    for key, value in payload.items():
        setattr(rule, key, value)

    db.commit()
    db.refresh(rule)
    return rule


@router.get("/metrics")
def metrics(db: Session = Depends(get_db)) -> dict:
    total_requests = db.query(func.count(models.RequestLog.id)).scalar() or 0
    unique_clients = db.query(func.count(models.ClientIdentity.client_id)).scalar() or 0
    quarantined_clients = (
        db.query(func.count(models.ClientIdentity.client_id))
        .filter(models.ClientIdentity.status == "quarantined")
        .scalar()
        or 0
    )
    window_start = datetime.utcnow() - timedelta(hours=1)
    incidents_last_hour = (
        db.query(func.count(models.Incident.id))
        .filter(models.Incident.timestamp >= window_start)
        .scalar()
        or 0
    )

    return {
        "total_requests": total_requests,
        "distinct_clients": unique_clients,
        "quarantined_clients": quarantined_clients,
        "incidents_last_hour": incidents_last_hour,
    }
