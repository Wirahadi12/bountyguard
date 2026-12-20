# BountyGuard

BountyGuard is a deterministic pre-submit guardrail for security researchers, built for Merry Shipmas (Fetch.ai) and live on Agentverse as @bountyguard, Builder No. 2196.

Before a report can be sent, it checks evidence and proof of concept, scope, impact, duplicate checks, own-account-only testing, secret leaks, and severity overclaims, then returns GO, HOLD, or NO-GO with a score, blockers, warnings, and next steps. It never auto-submits. Human approval of the exact text is always required.

GO now requires a concrete asset or endpoint, an observed result, and repeatable steps. Keywords alone return HOLD.

## Run

python3 demo.py
python3 -m pytest -q

Demo results: a clean dummy report returns GO 100, a critical overclaim without evidence returns NO-GO 0, a fake secret returns NO-GO with redaction, and keyword stuffing returns HOLD. Tests pass 13 of 13, including adversarial prompt injection, secret spacing, bearer token shape, malformed input, scope ambiguity, duplicate ambiguity, keyword stuffing, and repeated keywords.

Agentverse: https://agentverse.ai/agents/details/agent1qwrymm7dryu3s2r756e70j3rmj6hangepksngkmxmpnenzgglfx92rzpdy6/profile

## Honest limits

The checks are lexical with a substance gate. A well-written fabricated report can still pass. This is not production-grade security and it does not prove a bug is valid.
