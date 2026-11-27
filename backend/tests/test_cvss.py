import pytest
from app.core.cvss import calculate_cvss_v31

def test_cvss_v31_critical_vector():
    # Heartbleed / Critical RCE style
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    score, severity = calculate_cvss_v31(vector)
    assert score == 9.8
    assert severity == "Critical"

def test_cvss_v31_high_vector():
    # Scope Changed XSS / SQLi
    vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"
    score, severity = calculate_cvss_v31(vector)
    assert 5.0 <= score <= 6.5
    assert severity == "Medium"

def test_cvss_v31_zero_impact():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    score, severity = calculate_cvss_v31(vector)
    assert score == 0.0
    assert severity == "None"
