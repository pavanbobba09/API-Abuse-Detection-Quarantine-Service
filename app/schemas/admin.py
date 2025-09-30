from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class Client(BaseModel):
    client_id: str
    ip_address: str
    api_key: Optional[str]
    status: str
    first_seen: datetime
    last_seen: datetime
    quarantine_reason: Optional[str]
    quarantine_at: Optional[datetime]

    class Config:
        orm_mode = True


class Incident(BaseModel):
    id: int
    timestamp: datetime
    client_id: str
    rule_id: str
    description: str
    detail: Optional[str]
    resolved: bool

    class Config:
        orm_mode = True


class Rule(BaseModel):
    rule_id: str
    name: str
    description: str
    threshold: Optional[int]
    window_seconds: Optional[int]
    enabled: bool
    metadata: Optional[str]
    severity: str
    updated_at: datetime

    class Config:
        orm_mode = True


class RuleUpdate(BaseModel):
    threshold: Optional[int] = Field(None, ge=0)
    window_seconds: Optional[int] = Field(None, ge=1)
    enabled: Optional[bool] = None
    metadata: Optional[str] = None
    severity: Optional[str] = None
