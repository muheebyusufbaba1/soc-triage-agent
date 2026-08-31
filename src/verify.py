"""
Verification step: catches the agent asserting things that are not actually
supported by the gathered context (e.g. claiming an IP is 'known malicious'
when the threat intel lookup returned 'unknown', or inventing a change ticket).

This directly targets the failure mode judges care about: agents being
confidently wrong. It doesn't re-run the LLM; it's a cheap, deterministic
grounding check against the same context bundle the agent was given.
"""


def verify_output(agent_output: dict, context: dict) -> dict:
    """
    Returns the agent_output with an added 'verification' block:
      - passed: bool
      - issues: list of strings describing any unsupported/ungrounded claims
    Does not silently fix the output -- it flags issues so a human reviewer
    (per ground rule 05) can see exactly what wasn't grounded.
    """
    issues = []
    evidence_text = str(context).lower()
    reasoning = str(agent_output.get("evidence", "")).lower() + " " + str(agent_output.get("reasoning", "")).lower()

    # 1. If the agent calls an IP "known bad" / "known malicious", that claim
    #    must be backed by a known_bad verdict somewhere in context.
    if ("known bad" in reasoning or "known malicious" in reasoning or "malicious ip" in reasoning):
        src_bad = context.get("src_ip_reputation", {}).get("verdict") == "known_bad"
        dst_bad = context.get("dest_ip_reputation", {}).get("verdict") == "known_bad"
        if not (src_bad or dst_bad):
            issues.append(
                "Agent claims a 'known bad' IP but no IP in the gathered context has a known_bad verdict."
            )

    # 2. If the agent references a change ticket, it must exist in context.
    if "chg-" in reasoning:
        if not context.get("change_ticket"):
            issues.append(
                "Agent references a change ticket, but no valid change_ticket was found in the gathered context."
            )

    # 3. Verdict must be one of the allowed enum values.
    allowed_verdicts = {"true_positive", "false_positive", "needs_investigation"}
    if agent_output.get("verdict") not in allowed_verdicts:
        issues.append(f"Verdict '{agent_output.get('verdict')}' is not one of {allowed_verdicts}.")

    # 4. High/critical severity true positives must be routed to human approval,
    #    never auto-closed or auto-actioned (ground rule 04).
    if agent_output.get("verdict") == "true_positive" and agent_output.get("severity") in ("high", "critical"):
        agent_output["requires_human_approval"] = True
    else:
        agent_output.setdefault("requires_human_approval", False)

    agent_output["verification"] = {
        "passed": len(issues) == 0,
        "issues": issues,
    }
    return agent_output
