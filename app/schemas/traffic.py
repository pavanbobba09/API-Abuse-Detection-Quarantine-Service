from datetime import datetime
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field


class RequestMetadata(BaseModel):
    headers: Optional[Dict[str, Any]] = None
    additional: Optional[Dict[str, Any]] = None


class IngestRequest(BaseModel):
    client_id: str = Field(..., description="Unique identifier for the client or session")
    api_key: Optional[str] = Field(None, description="API key used for the request")
    ip_address: str = Field(..., description="IP address of the requester")
    endpoint: str = Field(..., description="Requested endpoint path")
    method: str = Field(..., description="HTTP method")
    status_code: Optional[int] = Field(None, description="HTTP status code observed by the upstream service")
    payload_size: Optional[int] = Field(None, description="Size of the request payload in bytes")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    metadata: Optional[RequestMetadata] = Field(None, description="Additional metadata such as headers or session info")


class DetectionEvent(BaseModel):
    rule_id: str
    description: str
    severity: str


class IngestResponse(BaseModel):
    accepted: bool
    quarantined: bool
    detection_events: list[DetectionEvent] = Field(default_factory=list)
    message: str = "OK"
