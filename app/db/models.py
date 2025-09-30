from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.db.database import Base


class ClientIdentity(Base):
    __tablename__ = "clients"

    client_id = Column(String, primary_key=True, index=True)
    ip_address = Column(String, nullable=False)
    api_key = Column(String, nullable=True)
    status = Column(String, default="active", nullable=False)
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    quarantine_reason = Column(String, nullable=True)
    quarantine_at = Column(DateTime, nullable=True)

    requests = relationship("RequestLog", back_populates="client", cascade="all, delete-orphan")
    incidents = relationship("Incident", back_populates="client", cascade="all, delete-orphan")


class RequestLog(Base):
    __tablename__ = "request_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    client_id = Column(String, ForeignKey("clients.client_id"), nullable=False, index=True)
    endpoint = Column(String, nullable=False, index=True)
    method = Column(String, nullable=False)
    status_code = Column(Integer, nullable=True)
    payload_size = Column(Integer, nullable=True)
    headers = Column(Text, nullable=True)
    metadata = Column(Text, nullable=True)

    client = relationship("ClientIdentity", back_populates="requests")


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    client_id = Column(String, ForeignKey("clients.client_id"), nullable=False, index=True)
    rule_id = Column(String, nullable=False)
    description = Column(String, nullable=False)
    detail = Column(Text, nullable=True)
    resolved = Column(Boolean, default=False, nullable=False)

    client = relationship("ClientIdentity", back_populates="incidents")


class DetectionRuleConfig(Base):
    __tablename__ = "detection_rules"

    rule_id = Column(String, primary_key=True)
    name = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    threshold = Column(Integer, nullable=True)
    window_seconds = Column(Integer, nullable=True)
    enabled = Column(Boolean, default=True, nullable=False)
    metadata = Column(Text, nullable=True)
    severity = Column(String, default="medium", nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class QuarantineAction(Base):
    __tablename__ = "quarantine_actions"

    id = Column(Integer, primary_key=True, index=True)
    client_id = Column(String, ForeignKey("clients.client_id"), nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    action = Column(String, nullable=False)
    reason = Column(String, nullable=True)
    performed_by = Column(String, nullable=True)

    client = relationship("ClientIdentity")
