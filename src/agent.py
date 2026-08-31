"""
Agent solution: the same triage task as baseline.py, but the agent is given
purposeful tools/context before it reasons, and its output is checked by a
deterministic verification step afterward.

Design choices (see README Improvement Changelog for why each was added):
  1. Context (tools):   asset inventory, threat intel, change-ticket lookup.
  2. Memory:             related incident history is searched and injected,
                          so recurring patterns across alerts/users surface
                          (e.g. the same user showing up in two alerts).
  3. Verification:       a grounding check catches claims not backed by the
                          retrieved evidence, and forces human approval on
                          any high/critical true positive (ground rule 04/05).
"""
import json as _json
from llm_client import call_llm, extract_json
from tools import gather_context
from verify import verify_output


AGENT_PROMPT_TEMPLATE = """You are a security analyst triaging an alert. You have been given the raw
alert PLUS supporting context gathered from the asset inventory (CMDB),
threat intel feed, change management system, and prior incident history.
Use this context to ground your decision -- do not claim something is
malicious or benign unless the context actually supports it.

Alert:
{alert_json}

Gathered context:
{context_json}

Decide: true_positive (real threat), false_positive (benign), or
needs_investigation (context is insufficient to decide confidently).

Respond ONLY with a JSON object:
{{"verdict": "...", "severity": "low|medium|high|critical", "evidence": "cite which piece of context supports this", "reasoning": "..."}}
"""


def triage_alert_agent(alert: dict, use_mock: bool = True, backend: str = "anthropic") -> dict:
    context = gather_context(alert)
    prompt = AGENT_PROMPT_TEMPLATE.format(
        alert_json=_json.dumps(alert, indent=2),
        context_json=_json.dumps(context, indent=2),
    )
    raw = call_llm(prompt, tag=f"agent_{alert['id']}", use_mock=use_mock, backend=backend)
    result = extract_json(raw)
    result = verify_output(result, context)
    result["alert_id"] = alert["id"]
    result["context_used"] = context
    return result
