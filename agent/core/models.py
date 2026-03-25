"""
Finding model — matches Dev 2's ingest contract exactly.
See DEV1_CONTRACT.md for field definitions.
"""
from dataclasses import dataclass, field
from typing import Optional
import time

VALID_VULN_TYPES = {
    "sqli", "xss", "broken_auth", "api_leak", "idor",
    "ssrf", "xxe", "ssti", "path_traversal", "open_redirect", "csrf", "other"
}


@dataclass
class Finding:
    vuln_type: str
    title: str
    endpoint: str
    http_method: str = "GET"
    parameter: Optional[str] = None
    payload: Optional[str] = None
    evidence: Optional[str] = None
    description: Optional[str] = None
    suggested_fix: Optional[str] = None
    confidence: float = 1.0
    cvss_vector: Optional[str] = None

    # Internal — not serialized to Dev 2 output
    _verified: bool = field(default=False, repr=False)
    _timestamp: float = field(default_factory=time.time, repr=False)

    def __post_init__(self):
        if self.vuln_type not in VALID_VULN_TYPES:
            raise ValueError(f"Unknown vuln_type: {self.vuln_type}")
        self.confidence = max(0.0, min(1.0, self.confidence))

    def to_dict(self) -> dict:
        """Serialize to the Dev 2 contract JSON format."""
        out = {
            "vuln_type": self.vuln_type,
            "title": self.title,
            "endpoint": self.endpoint,
            "http_method": self.http_method,
            "confidence": round(self.confidence, 3),
        }
        if self.parameter:
            out["parameter"] = self.parameter
        if self.payload:
            out["payload"] = self.payload
        if self.evidence:
            out["evidence"] = self.evidence[:2000]  # truncate large responses
        if self.description:
            out["description"] = self.description
        if self.suggested_fix:
            out["suggested_fix"] = self.suggested_fix
        if self.cvss_vector:
            out["cvss_vector"] = self.cvss_vector
        return out
