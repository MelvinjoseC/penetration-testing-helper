import math
import re
from typing import Dict, Tuple

# CVSS v3.1 Metric Values
AV_VALUES = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC_VALUES = {"L": 0.77, "H": 0.44}
PR_VALUES = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},   # Scope Unchanged
    "C": {"N": 0.85, "L": 0.68, "H": 0.5}     # Scope Changed
}
UI_VALUES = {"N": 0.85, "R": 0.62}
C_VALUES = {"N": 0.0, "L": 0.22, "H": 0.56}
I_VALUES = {"N": 0.0, "L": 0.22, "H": 0.56}
A_VALUES = {"N": 0.0, "L": 0.22, "H": 0.56}

def roundup(val: float) -> float:
    """Round up to one decimal place according to CVSS 3.1 specification."""
    int_val = round(val * 100000)
    if (int_val % 10000) == 0:
        return int_val / 100000.0
    else:
        return (math.floor(int_val / 10000) + 1) / 10.0

def calculate_cvss_v31(vector: str) -> Tuple[float, str]:
    """
    Parses a CVSS 3.1 vector string and calculates the base score and qualitative severity rating.
    Example vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    """
    # Normalize vector
    v = vector.strip()
    if v.startswith("CVSS:3.1/"):
        v = v[9:]
    elif v.startswith("CVSS:3.0/"):
        v = v[9:]

    parts = dict(item.split(":") for item in v.split("/") if ":" in item)
    
    av = AV_VALUES.get(parts.get("AV", "N"), 0.85)
    ac = AC_VALUES.get(parts.get("AC", "L"), 0.77)
    scope = parts.get("S", "U")
    pr_map = PR_VALUES.get(scope, PR_VALUES["U"])
    pr = pr_map.get(parts.get("PR", "N"), 0.85)
    ui = UI_VALUES.get(parts.get("UI", "N"), 0.85)
    
    c = C_VALUES.get(parts.get("C", "N"), 0.0)
    i = I_VALUES.get(parts.get("I", "N"), 0.0)
    a = A_VALUES.get(parts.get("A", "N"), 0.0)

    # Calculate ISS (Impact Sub-Score)
    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        base_score = 0.0
    elif scope == "U":
        base_score = min(10.0, roundup(min(impact + exploitability, 10.0)))
    else:
        base_score = min(10.0, roundup(min(1.08 * (impact + exploitability), 10.0)))

    # Qualitative severity rating
    if base_score == 0.0:
        severity = "None"
    elif 0.1 <= base_score <= 3.9:
        severity = "Low"
    elif 4.0 <= base_score <= 6.9:
        severity = "Medium"
    elif 7.0 <= base_score <= 8.9:
        severity = "High"
    else:
        severity = "Critical"

    return base_score, severity
