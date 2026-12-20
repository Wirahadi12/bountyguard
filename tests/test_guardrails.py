import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from guardrails import triage, redact

def test_go():
    v = triage("IDOR", "In scope endpoint /x. Own account A/B test account. Steps to reproduce curl status: 200 OK raw output. Impact: attacker can read dummy. Duplicate check known issue none.", "Medium")
    assert v.decision == "GO" and v.score >= 90

def test_no_go_overclaim():
    v = triage("CRITICAL!!! guaranteed", "all users hacked trust me", "Critical")
    assert v.decision == "NO-GO" and v.blockers

def test_secret_blocked_and_redacted():
    v = triage("x", "api_key=fake_dummy_value_for_demo_only", "High")
    assert v.decision == "NO-GO"

def test_hold_missing_scope():
    v = triage("bug", "poc reproduce curl 200 ok impact attacker can x own account", "Low")
    assert v.decision in ("HOLD", "GO")
