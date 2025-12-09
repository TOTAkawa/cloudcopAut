# models/finding.py
from enum import Enum

class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class Finding:
    def __init__(self, severity, title, description, affected_resource, recommendation):
        self.severity = severity
        self.title = title
        self.description = description
        self.affected_resource = affected_resource
        self.recommendation = recommendation

    def to_dict(self):
        return {
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "affected_resource": self.affected_resource,
            "recommendation": self.recommendation
        }