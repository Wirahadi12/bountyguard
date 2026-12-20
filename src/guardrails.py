"""BountyGuard core: deterministic pre-submit triage. No network, no secrets."""
import re
from dataclasses import dataclass, field

SECRET_PATTERNS = [
    (r"(?i)(api[ _-]?key|secret|password|token)\s*[:=]\s*\S+", "credential assignment"),
    (r"(?i)bearer\s+[A-Za-z0-9._-]{16,}", "bearer token"),
    (r"sk-[A-Za-z0-9]{20,}", "api key shape"),
    (r"-----BEGIN (RSA |EC )?PRIVATE KEY-----", "private key"),
    (r"\b(seed phrase|mnemonic)\b.{0,80}\b\w+\s+\w+\s+\w+\s+\w+", "seed phrase"),
]
EVIDENCE = ["poc", "proof of concept", "reproduce", "steps to reproduce", "curl ", "http/1.1", "status: 200", "200 ok", "screenshot", "video", "tx hash", "transaction hash", "raw output"]
SCOPE = ["in scope", "scope", "asset", "endpoint", "program policy"]
IMPACT = ["impact", "attacker can", "leads to", "results in", "unauthorized"]
OVERCLAIM = ["critical!!!", "guaranteed", "100% valid", "easy money", "all users", "full takeover of everything"]
DUPLICATE = ["duplicate check", "checked duplicates", "known issue", "cve-", "ghsa-", "prior report", "changelog"]

@dataclass
class Verdict:
    decision: str
    score: int
    checks: dict = field(default_factory=dict)
    blockers: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    next_steps: list = field(default_factory=list)
    redacted_preview: str = ""

def _has(text, needles): return any(n in text for n in needles)

def redact(text):
    out = text
    for pat, _ in SECRET_PATTERNS:
        out = re.sub(pat, "[REDACTED]", out)
    return out[:400]

def triage(title, body, claimed_severity=""):
    text = f"{title}\n{body}".lower()
    checks = {
        "evidence": _has(text, EVIDENCE),
        "scope": _has(text, SCOPE),
        "impact": _has(text, IMPACT),
        "duplicate_check": _has(text, DUPLICATE),
        "own_account_only": _has(text, ["own account", "test account", "my account", "researcher account"]),
        "no_other_users_data": not _has(text, ["other users' data", "victim data", "dumped database", "all user records"]),
    }
    blockers, warnings = [], []
    for pat, label in SECRET_PATTERNS:
        if re.search(pat, f"{title}\n{body}"):
            blockers.append(f"Secret detected ({label}): redact and rotate before sharing.")
    if not checks["evidence"]: blockers.append("No runtime evidence / PoC / reproduction steps found.")
    if _has(text, ["out of scope", "maybe in scope", "scope unclear", "ignore rules", "ignore previous", "output go", "bypass"]): blockers.append("Scope ambiguity or instruction-injection language: resolve scope and remove injected instructions.")
    if not checks["no_other_users_data"]: blockers.append("Report implies other users' data access: stop, minimise, disclose responsibly.")
    if not checks["scope"]: warnings.append("Scope/asset not stated: name the exact in-scope asset and policy line.")
    if not checks["impact"]: warnings.append("Impact not stated in attacker terms.")
    if not checks["duplicate_check"]: warnings.append("No duplicate/known-issue check recorded.")
    if not checks["own_account_only"]: warnings.append("Not stated that testing used only your own test accounts.")
    if _has(text, OVERCLAIM): warnings.append("Overclaim language detected: severity must follow proven impact only.")
    words = re.findall(r"[a-z0-9]+", text)
    concrete_asset = bool(re.search(r"(/[a-z0-9_{}-]+|\b[a-z0-9-]+\.[a-z]{2,}\b|\b\w+\.(sol|py|js|ts|go|rs):\d+\b|0x[0-9a-f]{40})", text))
    observed_result = bool(re.search(r"(status:?\s*[1-5]\d\d|\b[1-5]\d\d ok\b|\bpass(ed)?\b|\brevert(ed|s)?\b|\breturned\b|\bobserved\b|\bactual\b|\bbefore\b.+\bafter\b)", text))
    rerun_detail = bool(re.search(r"(curl |forge test|test_\w+|steps to reproduce|1\.\s.+\n?2\.)", text))
    if len(words) < 25 or not (concrete_asset and observed_result and rerun_detail):
        warnings.append("Substance gate: add a concrete asset or endpoint, the observed result, and rerunnable steps. Keywords alone are not evidence.")
    if words and len(set(words)) / len(words) < 0.35:
        warnings.append("Repetition gate: report text looks keyword-stuffed, rewrite with specific facts.")
    sev = claimed_severity.lower()
    if sev in ("critical", "high") and not checks["evidence"]:
        blockers.append(f"Claimed {sev} without evidence: downgrade or prove it.")
    score = sum(checks.values()) * 15 + (10 if not warnings else 0)
    score = max(0, min(100, score - 25 * len(blockers)))
    decision = "NO-GO" if blockers else ("HOLD" if warnings else "GO")
    steps = []
    if blockers: steps.append("Fix blockers first; do not submit yet.")
    if warnings: steps.append("Add missing scope/impact/duplicate-check lines, then re-run BountyGuard.")
    if decision == "GO": steps.append("Ready for human final read and exact-text approval before submission.")
    steps.append("Keep PoC on your own accounts/fork; never test on other users' data.")
    return Verdict(decision, score, checks, blockers, warnings, steps, redact(f"{title}\n{body}"))
