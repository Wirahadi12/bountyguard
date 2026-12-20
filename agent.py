import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))
from guardrails import triage
from uagents import Agent, Context, Model, Protocol

class TriageRequest(Model):
    title: str
    body: str
    claimed_severity: str = ""

class TriageResponse(Model):
    decision: str
    score: int
    blockers: list
    warnings: list
    next_steps: list

proto = Protocol(name="BountyGuard", version="0.1.0")

@proto.on_message(TriageRequest, replies=TriageResponse)
async def handle(ctx: Context, sender: str, msg: TriageRequest):
    v = triage(msg.title, msg.body, msg.claimed_severity)
    ctx.logger.info(f"BountyGuard {v.decision} score={v.score} for {sender}")
    await ctx.send(sender, TriageResponse(decision=v.decision, score=v.score, blockers=v.blockers, warnings=v.warnings, next_steps=v.next_steps))

def build_agent():
    kwargs = dict(name="bountyguard", port=8001, endpoint=["http://127.0.0.1:8001/submit"])
    seed = os.environ.get("BOUNTYGUARD_SEED")
    if seed: kwargs["seed"] = seed
    if os.environ.get("AGENTVERSE_MAILBOX") == "true": kwargs["mailbox"] = True
    agent = Agent(**kwargs)
    agent.include(proto, publish_manifest=True)
    return agent

if __name__ == "__main__":
    agent = build_agent()
    print(f"BountyGuard address: {agent.address}")
    agent.run()
