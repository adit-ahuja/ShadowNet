"""
CVSS v3.1 Scoring Engine
Implements the full CVSS v3.1 specification formula.
Reference: https://www.first.org/cvss/v3.1/specification-document
"""
import math
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from core.models import Severity, VulnType


# ─── CVSS v3.1 metric enums ───────────────────────────────────────────────────

class AttackVector(str, Enum):
    NETWORK = "N"
    ADJACENT = "A"
    LOCAL = "L"
    PHYSICAL = "P"


class AttackComplexity(str, Enum):
    LOW = "L"
    HIGH = "H"


class PrivilegesRequired(str, Enum):
    NONE = "N"
    LOW = "L"
    HIGH = "H"


class UserInteraction(str, Enum):
    NONE = "N"
    REQUIRED = "R"


class Scope(str, Enum):
    UNCHANGED = "U"
    CHANGED = "C"


class Impact(str, Enum):
    NONE = "N"
    LOW = "L"
    HIGH = "H"


# ─── Numeric weights ─────────────────────────────────────────────────────────

AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC_WEIGHTS = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.50, "H": 0.50}
UI_WEIGHTS = {"N": 0.85, "R": 0.62}
IMPACT_WEIGHTS = {"N": 0.0, "L": 0.22, "H": 0.56}


@dataclass
class CVSSVector:
    attack_vector: AttackVector = AttackVector.NETWORK
    attack_complexity: AttackComplexity = AttackComplexity.LOW
    privileges_required: PrivilegesRequired = PrivilegesRequired.NONE
    user_interaction: UserInteraction = UserInteraction.NONE
    scope: Scope = Scope.UNCHANGED
    confidentiality: Impact = Impact.HIGH
    integrity: Impact = Impact.HIGH
    availability: Impact = Impact.LOW

    def to_string(self) -> str:
        return (
            f"CVSS:3.1/AV:{self.attack_vector.value}"
            f"/AC:{self.attack_complexity.value}"
            f"/PR:{self.privileges_required.value}"
            f"/UI:{self.user_interaction.value}"
            f"/S:{self.scope.value}"
            f"/C:{self.confidentiality.value}"
            f"/I:{self.integrity.value}"
            f"/A:{self.availability.value}"
        )

    @classmethod
    def from_string(cls, vector: str) -> "CVSSVector":
        """Parse a CVSS:3.1/AV:N/AC:L/... string."""
        parts = {}
        for segment in vector.replace("CVSS:3.1/", "").split("/"):
            k, v = segment.split(":")
            parts[k] = v
        return cls(
            attack_vector=AttackVector(parts["AV"]),
            attack_complexity=AttackComplexity(parts["AC"]),
            privileges_required=PrivilegesRequired(parts["PR"]),
            user_interaction=UserInteraction(parts["UI"]),
            scope=Scope(parts["S"]),
            confidentiality=Impact(parts["C"]),
            integrity=Impact(parts["I"]),
            availability=Impact(parts["A"]),
        )


def _roundup(x: float) -> float:
    """CVSS-specified rounding: round up to nearest 0.1."""
    return math.ceil(x * 10) / 10


def calculate_cvss(vector: CVSSVector) -> float:
    """
    Calculate CVSS v3.1 Base Score.
    Returns a float in [0.0, 10.0].
    """
    scope_changed = vector.scope == Scope.CHANGED
    pr_weights = PR_CHANGED if scope_changed else PR_UNCHANGED

    av = AV_WEIGHTS[vector.attack_vector.value]
    ac = AC_WEIGHTS[vector.attack_complexity.value]
    pr = pr_weights[vector.privileges_required.value]
    ui = UI_WEIGHTS[vector.user_interaction.value]
    c  = IMPACT_WEIGHTS[vector.confidentiality.value]
    i  = IMPACT_WEIGHTS[vector.integrity.value]
    a  = IMPACT_WEIGHTS[vector.availability.value]

    # Impact sub-score
    iss = 1 - (1 - c) * (1 - i) * (1 - a)

    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0

    if scope_changed:
        base = _roundup(min(1.08 * (impact + exploitability), 10))
    else:
        base = _roundup(min(impact + exploitability, 10))

    return base


def score_to_severity(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    elif score >= 7.0:
        return Severity.HIGH
    elif score >= 4.0:
        return Severity.MEDIUM
    elif score > 0.0:
        return Severity.LOW
    return Severity.INFO


# ─── Default vectors per vuln type ──────────────────────────────────────────

DEFAULT_VECTORS: dict[VulnType, CVSSVector] = {
    VulnType.SQLI: CVSSVector(
        attack_vector=AttackVector.NETWORK,
        attack_complexity=AttackComplexity.LOW,
        privileges_required=PrivilegesRequired.NONE,
        user_interaction=UserInteraction.NONE,
        scope=Scope.CHANGED,
        confidentiality=Impact.HIGH,
        integrity=Impact.HIGH,
        availability=Impact.LOW,
    ),
    VulnType.XSS: CVSSVector(
        attack_vector=AttackVector.NETWORK,
        attack_complexity=AttackComplexity.LOW,
        privileges_required=PrivilegesRequired.NONE,
        user_interaction=UserInteraction.REQUIRED,
        scope=Scope.CHANGED,
        confidentiality=Impact.LOW,
        integrity=Impact.LOW,
        availability=Impact.NONE,
    ),
    VulnType.BROKEN_AUTH: CVSSVector(
        attack_vector=AttackVector.NETWORK,
        attack_complexity=AttackComplexity.LOW,
        privileges_required=PrivilegesRequired.NONE,
        user_interaction=UserInteraction.NONE,
        scope=Scope.UNCHANGED,
        confidentiality=Impact.HIGH,
        integrity=Impact.HIGH,
        availability=Impact.HIGH,
    ),
    VulnType.API_LEAK: CVSSVector(
        attack_vector=AttackVector.NETWORK,
        attack_complexity=AttackComplexity.LOW,
        privileges_required=PrivilegesRequired.NONE,
        user_interaction=UserInteraction.NONE,
        scope=Scope.UNCHANGED,
        confidentiality=Impact.HIGH,
        integrity=Impact.NONE,
        availability=Impact.NONE,
    ),
    VulnType.SSRF: CVSSVector(
        attack_vector=AttackVector.NETWORK,
        attack_complexity=AttackComplexity.LOW,
        privileges_required=PrivilegesRequired.NONE,
        user_interaction=UserInteraction.NONE,
        scope=Scope.CHANGED,
        confidentiality=Impact.HIGH,
        integrity=Impact.LOW,
        availability=Impact.NONE,
    ),
    VulnType.IDOR: CVSSVector(
        attack_vector=AttackVector.NETWORK,
        attack_complexity=AttackComplexity.LOW,
        privileges_required=PrivilegesRequired.LOW,
        user_interaction=UserInteraction.NONE,
        scope=Scope.UNCHANGED,
        confidentiality=Impact.HIGH,
        integrity=Impact.HIGH,
        availability=Impact.NONE,
    ),
}


def score_finding(
    vuln_type: VulnType,
    custom_vector: Optional[CVSSVector] = None,
) -> tuple[CVSSVector, float, Severity]:
    """
    Score a finding. Uses a custom vector if provided, otherwise falls back
    to the default vector for the vuln type.
    Returns (vector, score, severity).
    """
    vector = custom_vector or DEFAULT_VECTORS.get(
        vuln_type,
        CVSSVector()  # network, low complexity, no privs — safe default
    )
    score = calculate_cvss(vector)
    severity = score_to_severity(score)
    return vector, score, severity
