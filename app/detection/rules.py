from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Optional

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db import models

settings = get_settings()


@dataclass
class DetectionResult:
    rule_id: str
    description: str
    severity: str


class DetectionRule:
    rule_id: str

    def __init__(self, config: models.DetectionRuleConfig | None = None):
        self.config = config

    @property
    def threshold(self) -> Optional[int]:
        if self.config and self.config.threshold is not None:
            return self.config.threshold
        return None

    @property
    def window_seconds(self) -> Optional[int]:
        if self.config and self.config.window_seconds is not None:
            return self.config.window_seconds
        return None

    @property
    def enabled(self) -> bool:
        if self.config:
            return self.config.enabled
        return True

    @property
    def severity(self) -> str:
        if self.config and self.config.severity:
            return self.config.severity
        return "medium"

    def evaluate(
        self,
        db: Session,
        request: models.RequestLog,
        client: models.ClientIdentity,
    ) -> Optional[DetectionResult]:
        raise NotImplementedError


class RateLimitRule(DetectionRule):
    rule_id = "rate_limit"

    def evaluate(self, db: Session, request: models.RequestLog, client: models.ClientIdentity) -> Optional[DetectionResult]:
        if not self.enabled:
            return None

        threshold = self.threshold or settings.rate_limit_threshold
        window = self.window_seconds or settings.rate_limit_window_seconds

        window_start = request.timestamp - timedelta(seconds=window)

        count = (
            db.query(models.RequestLog)
            .filter(
                models.RequestLog.client_id == client.client_id,
                models.RequestLog.timestamp >= window_start,
            )
            .count()
        )

        if count > threshold:
            description = (
                f"Client exceeded {threshold} requests within {window} seconds (observed {count})."
            )
            return DetectionResult(self.rule_id, description, self.severity)
        return None


class RestrictedEndpointRule(DetectionRule):
    rule_id = "restricted_endpoint"

    def evaluate(self, db: Session, request: models.RequestLog, client: models.ClientIdentity) -> Optional[DetectionResult]:
        if not self.enabled:
            return None

        restricted_endpoints = settings.restricted_endpoints
        threshold = self.threshold or settings.restricted_endpoint_threshold
        window = self.window_seconds or 600

        if not any(request.endpoint.startswith(ep) for ep in restricted_endpoints):
            return None

        window_start = request.timestamp - timedelta(seconds=window)

        like_clauses = [models.RequestLog.endpoint.like(f"{ep}%") for ep in restricted_endpoints]

        attempts = (
            db.query(models.RequestLog)
            .filter(
                models.RequestLog.client_id == client.client_id,
                models.RequestLog.timestamp >= window_start,
                or_(*like_clauses),
            )
            .count()
        )

        if attempts >= threshold:
            description = (
                f"Client attempted restricted endpoints {attempts} times within {window} seconds."
            )
            return DetectionResult(self.rule_id, description, self.severity)
        return None


class CredentialStuffingRule(DetectionRule):
    rule_id = "credential_stuffing"

    def evaluate(self, db: Session, request: models.RequestLog, client: models.ClientIdentity) -> Optional[DetectionResult]:
        if not self.enabled:
            return None

        if request.status_code not in (401, 403):
            return None

        threshold = self.threshold or settings.credential_stuffing_threshold
        window = self.window_seconds or 300
        window_start = request.timestamp - timedelta(seconds=window)

        failed_attempts = (
            db.query(models.RequestLog)
            .filter(
                models.RequestLog.client_id == client.client_id,
                models.RequestLog.timestamp >= window_start,
                models.RequestLog.status_code.in_([401, 403]),
            )
            .count()
        )

        if failed_attempts >= threshold:
            description = (
                f"Detected {failed_attempts} authentication failures within {window} seconds."
            )
            return DetectionResult(self.rule_id, description, self.severity)
        return None


class SuspiciousPayloadRule(DetectionRule):
    rule_id = "suspicious_payload"
    malicious_markers = ["select ", "union ", "drop table", " or 1=1", "<script", "../"]

    def evaluate(self, db: Session, request: models.RequestLog, client: models.ClientIdentity) -> Optional[DetectionResult]:
        if not self.enabled:
            return None

        threshold = self.threshold or settings.payload_size_threshold
        suspicious_size = request.payload_size is not None and request.payload_size > threshold

        suspicious_content = False
        if request.metadata:
            payload_lower = request.metadata.lower()
            suspicious_content = any(marker in payload_lower for marker in self.malicious_markers)

        if suspicious_size or suspicious_content:
            detail = "payload size" if suspicious_size else "payload content"
            description = f"Detected suspicious {detail} for client request."
            return DetectionResult(self.rule_id, description, self.severity)
        return None
