from __future__ import annotations

import json
from typing import List, Optional, Tuple

from sqlalchemy.orm import Session

from app.detection.engine import DetectionEngine
from app.detection.rules import DetectionResult
from app.db import models
from app.schemas.traffic import IngestRequest
from app.services.quarantine_service import QuarantineService


class MonitorService:
    def __init__(self, db: Session):
        self.db = db
        self.quarantine_service = QuarantineService(db)

    def get_client(self, client_id: str) -> Optional[models.ClientIdentity]:
        return self.db.get(models.ClientIdentity, client_id)

    def _get_or_create_client(self, payload: IngestRequest) -> models.ClientIdentity:
        client = self.get_client(payload.client_id)
        if client:
            client.ip_address = payload.ip_address
            if payload.api_key:
                client.api_key = payload.api_key
            client.last_seen = payload.timestamp
            return client

        client = models.ClientIdentity(
            client_id=payload.client_id,
            ip_address=payload.ip_address,
            api_key=payload.api_key,
            first_seen=payload.timestamp,
            last_seen=payload.timestamp,
        )
        self.db.add(client)
        self.db.flush()
        return client

    def record_request(self, payload: IngestRequest) -> Tuple[models.RequestLog, models.ClientIdentity]:
        client = self._get_or_create_client(payload)

        metadata_blob = None
        if payload.metadata:
            metadata_blob = json.dumps(payload.metadata.dict(exclude_none=True))

        headers_blob = None
        if payload.metadata and payload.metadata.headers:
            headers_blob = json.dumps(payload.metadata.headers)

        log_entry = models.RequestLog(
            client_id=client.client_id,
            endpoint=payload.endpoint,
            method=payload.method,
            status_code=payload.status_code,
            payload_size=payload.payload_size,
            timestamp=payload.timestamp,
            headers=headers_blob,
            metadata=metadata_blob,
        )
        self.db.add(log_entry)
        self.db.commit()
        self.db.refresh(log_entry)
        self.db.refresh(client)
        return log_entry, client

    def evaluate_request(self, request_log: models.RequestLog, client: models.ClientIdentity) -> List[DetectionResult]:
        engine = DetectionEngine(self.db)
        events = engine.evaluate(request_log, client)

        for event in events:
            incident = models.Incident(
                client_id=client.client_id,
                rule_id=event.rule_id,
                description=event.description,
                detail=f"Severity: {event.severity}",
            )
            self.db.add(incident)

        if events:
            top_event = events[0]
            self.quarantine_service.quarantine_client(
                client,
                reason=top_event.description,
                rule_id=top_event.rule_id,
            )

        self.db.commit()
        return events
