"""
Baseline: "one direct prompt with basic instructions" (the exact baseline
type suggested in the hackathon brief). The model sees only the raw alert --
no asset inventory, no threat intel, no incident history, no verification.
This represents how a lone analyst (or a naive AI helper) would triage an
alert without pulling up any supporting tools.
"""
from llm_client import call_llm, extract_json


BASELINE_PROMPT_TEMPLATE = """BASELINE_TASK
You are a security analyst. Triage the following alert and decide if it is a
true_positive (real threat), false_positive (benign), or needs_investigation.

Alert:
{alert_json}

Respond ONLY with a JSON object: {{"verdict": "...", "severity": "low|medium|high|critical", "evidence": "...", "reasoning": "..."}}
"""


def triage_alert_baseline(alert: dict, use_mock: bool = True, backend: str = "anthropic") -> dict:
    import json as _json
    prompt = BASELINE_PROMPT_TEMPLATE.format(alert_json=_json.dumps(alert, indent=2))
    raw = call_llm(prompt, tag=f"baseline_{alert['id']}", use_mock=use_mock, backend=backend)
    result = extract_json(raw)
    result["alert_id"] = alert["id"]
    return result
