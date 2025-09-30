from __future__ import annotations

from typing import List

from sqlalchemy.orm import Session

from app.db import models
from app.detection import rules as rule_defs

DEFAULT_RULE_DEFINITIONS = [
    {
        "rule_id": rule_defs.RateLimitRule.rule_id,
        "name": "Rate Limiting",
        "description": "Detects unusually high request volume from a client within a time window.",
        "threshold": None,
        "window_seconds": None,
        "severity": "high",
    },
    {
        "rule_id": rule_defs.RestrictedEndpointRule.rule_id,
        "name": "Restricted Endpoint Probing",
        "description": "Detects repeated attempts to access protected endpoints.",
        "threshold": None,
        "window_seconds": None,
        "severity": "high",
    },
    {
        "rule_id": rule_defs.CredentialStuffingRule.rule_id,
        "name": "Credential Stuffing",
        "description": "Detects spikes in failed authentication attempts.",
        "threshold": None,
        "window_seconds": None,
        "severity": "critical",
    },
    {
        "rule_id": rule_defs.SuspiciousPayloadRule.rule_id,
        "name": "Suspicious Payload",
        "description": "Detects suspicious payload sizes or contents indicating potential abuse.",
        "threshold": None,
        "window_seconds": None,
        "severity": "medium",
    },
]


def ensure_default_rules(db: Session) -> None:
    existing = {row[0] for row in db.query(models.DetectionRuleConfig.rule_id).all()}
    created = False
    for definition in DEFAULT_RULE_DEFINITIONS:
        if definition["rule_id"] in existing:
            continue
        rule = models.DetectionRuleConfig(
            rule_id=definition["rule_id"],
            name=definition["name"],
            description=definition["description"],
            threshold=definition.get("threshold"),
            window_seconds=definition.get("window_seconds"),
            enabled=True,
            metadata=None,
            severity=definition.get("severity", "medium"),
        )
        db.add(rule)
        created = True
    if created:
        db.commit()


class DetectionEngine:
    def __init__(self, db: Session):
        self.db = db
        ensure_default_rules(db)
        self._rules = self._load_rules()

    def _load_rules(self) -> List[rule_defs.DetectionRule]:
        configs = {config.rule_id: config for config in self.db.query(models.DetectionRuleConfig).all()}

        return [
            rule_defs.RateLimitRule(configs.get(rule_defs.RateLimitRule.rule_id)),
            rule_defs.RestrictedEndpointRule(configs.get(rule_defs.RestrictedEndpointRule.rule_id)),
            rule_defs.CredentialStuffingRule(configs.get(rule_defs.CredentialStuffingRule.rule_id)),
            rule_defs.SuspiciousPayloadRule(configs.get(rule_defs.SuspiciousPayloadRule.rule_id)),
        ]

    def evaluate(self, request: models.RequestLog, client: models.ClientIdentity) -> List[rule_defs.DetectionResult]:
        events: List[rule_defs.DetectionResult] = []
        for rule in self._rules:
            result = rule.evaluate(self.db, request, client)
            if result:
                events.append(result)
        return events
