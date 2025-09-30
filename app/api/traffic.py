from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.deps import get_db
from app.schemas.traffic import DetectionEvent, IngestRequest, IngestResponse
from app.services.monitor_service import MonitorService

router = APIRouter(prefix="/traffic", tags=["traffic"])


@router.post("/ingest", response_model=IngestResponse)
def ingest_request(payload: IngestRequest, db: Session = Depends(get_db)) -> IngestResponse:
    service = MonitorService(db)
    existing_client = service.get_client(payload.client_id)
    was_quarantined = existing_client.status == "quarantined" if existing_client else False

    request_log, client = service.record_request(payload)

    if was_quarantined:
        return IngestResponse(
            accepted=False,
            quarantined=True,
            detection_events=[],
            message="Client is quarantined; request blocked",
        )

    events = service.evaluate_request(request_log, client)

    return IngestResponse(
        accepted=True,
        quarantined=client.status == "quarantined",
        detection_events=[
            DetectionEvent(rule_id=event.rule_id, description=event.description, severity=event.severity)
            for event in events
        ],
        message="Quarantined" if client.status == "quarantined" else "OK",
    )
