"""Minimal CVSS v3.x / v4.0 vector parsing for the exploitability attributes."""

import re
from typing import Final

_PREFIX: Final = re.compile(r"^CVSS:(3\.[01]|4\.0)/")

_AV: Final = {"N": "network", "A": "adjacent", "L": "local", "P": "physical"}
_AC: Final = {"L": "low", "H": "high"}
_PR: Final = {"N": "none", "L": "low", "H": "high"}
_UI_V3: Final = {"N": "none", "R": "required"}
_UI_V4: Final = {"N": "none", "P": "passive", "A": "active"}
_IMPACT: Final = {"H": "high", "L": "low", "N": "none"}
_SCOPE: Final = {"U": "unchanged", "C": "changed"}


def normalize_vector(value: object) -> str | None:
    """Return a stripped CVSS 3.x/4.0 vector string, or None when it is not one."""
    if not isinstance(value, str):
        return None
    vector = value.strip()
    return vector if _PREFIX.match(vector) and len(vector) <= 256 else None


def parse_vector(vector: str | None) -> dict[str, str]:
    """Map a v3.x/v4.0 vector to exploitability attributes and C/I/A impact levels."""
    if normalize_vector(vector) is None or vector is None:
        return {}
    version = vector.split("/", 1)[0].removeprefix("CVSS:")
    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    ui = (_UI_V4 if version == "4.0" else _UI_V3).get(metrics.get("UI", ""))
    values = {
        "attack_vector": _AV.get(metrics.get("AV", "")),
        "attack_complexity": _AC.get(metrics.get("AC", "")),
        "privileges_required": _PR.get(metrics.get("PR", "")),
        "user_interaction": ui,
        "confidentiality": _IMPACT.get(metrics.get("VC" if version == "4.0" else "C", "")),
        "integrity": _IMPACT.get(metrics.get("VI" if version == "4.0" else "I", "")),
        "availability": _IMPACT.get(metrics.get("VA" if version == "4.0" else "A", "")),
        "scope": _SCOPE.get(metrics.get("S", "")) if version != "4.0" else None,
    }
    return {key: value for key, value in values.items() if value is not None}
