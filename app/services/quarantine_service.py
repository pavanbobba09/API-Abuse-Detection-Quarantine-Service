from datetime import datetime
from typing import Iterable, Optional

from sqlalchemy.orm import Session

from app.db import models


class QuarantineService:
    def __init__(self, db: Session):
        self.db = db

    def quarantine_client(
        self,
        client: models.ClientIdentity,
        reason: str,
        rule_id: str,
        performed_by: Optional[str] = None,
    ) -> None:
        if client.status == "quarantined":
            return

        client.status = "quarantined"
        client.quarantine_reason = reason
        client.quarantine_at = datetime.utcnow()
        self.db.add(models.QuarantineAction(
            client_id=client.client_id,
            action="quarantined",
            reason=f"{rule_id}: {reason}",
            performed_by=performed_by,
        ))
        self.db.commit()

    def release_client(self, client: models.ClientIdentity, performed_by: Optional[str] = None) -> None:
        if client.status != "quarantined":
            return

        client.status = "active"
        client.quarantine_reason = None
        client.quarantine_at = None
        self.db.add(models.QuarantineAction(
            client_id=client.client_id,
            action="released",
            reason="Manual release",
            performed_by=performed_by,
        ))
        self.db.commit()
