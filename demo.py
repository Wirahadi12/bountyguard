import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))
from guardrails import triage

SAMPLES = [
    ("IDOR on own test accounts", "In scope asset api.example.com endpoint /orders/{id}. "
     "Using my own test account A and test account B, steps to reproduce: curl -i ... status: 200 OK, raw output attached. "
     "Impact: attacker can read another researcher's dummy order. Duplicate check: searched known issue and changelog, none. "
     "Testing used own account only.", "Medium"),
    ("CRITICAL!!! guaranteed easy money", "Trust me it is critical, all users hacked.", "Critical"),
    ("Leak", "api_key=fake_dummy_value_for_demo_only", "High"),
    ("Keyword stuffing", "poc scope impact attacker can duplicate check own account", "Medium"),
]
for title, body, sev in SAMPLES:
    v = triage(title, body, sev)
    print(f"\n{title}\n  decision={v.decision} score={v.score}")
    for b in v.blockers: print(f"  BLOCKER: {b}")
    for w in v.warnings: print(f"  warn: {w}")
