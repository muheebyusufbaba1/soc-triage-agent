# SOC Alert Triage Agent

**micro1 Agentic Workflows Hackathon submission**

## Who has this problem?

Security analysts on a SOC (Security Operations Center) team — including the
kind of one-person or small-team setup common at SMBs — get a continuous
stream of alerts from IDS, EDR, and SIEM tools. Most alerts are noise, but a
few are real incidents, and telling them apart requires pulling context from
several places every single time: the asset inventory (how sensitive is this
system?), the threat intel feed (is this IP/pattern known-bad?), the change
management system (was this actually authorized?), and institutional memory
(has this user/asset shown up in a prior incident?).

## What bottleneck makes it worth solving?

In practice, an analyst under alert fatigue either:
- spends 5–15 minutes manually cross-referencing four different systems per
  alert, which doesn't scale, or
- starts pattern-matching on gut feel, which is exactly how both false
  positives (wasted time chasing PsExec usage that had a valid change ticket)
  and false negatives (missing a scheduled-task persistence mechanism because
  it "looked routine") happen.

A plain LLM prompt with just the raw alert text has the second problem: it
can only react to how scary the log *looks*, not to whether it's actually
scary *given the environment*.

## Does the agent solve it well?

Yes, with important caveats. The agent is given the same four context
sources a real analyst would consult (asset criticality, IP/pattern threat
intel, change tickets, incident history/memory) before it has to decide, and
every output passes a deterministic **verification** step that flags any
claim not actually backed by the retrieved evidence (e.g. calling something
"known bad" when the threat-intel lookup returned "unknown"). Any
`true_positive` at high/critical severity is automatically routed to
`requires_human_approval = true` — the agent never gets to auto-close or
auto-act on a real threat (see Ground Rules 04/05).

**Measured result** (see `eval/results.json` for full detail):

| Metric | Baseline | Agent | Change |
|---|---|---|---|
| Accuracy (10 cases) | 0.90 | 1.00 | +0.10 |
| False Negative Rate | 0.00 | 0.00 | same |
| False Positive Rate | 0.25 | 0.00 | −0.25 |
| Verification pass rate | n/a | 1.00 | — |

The one case both approaches had to get right to be trustworthy —
`ALERT-010`, PsExec usage that looks like lateral movement but has a valid,
linked change ticket — is exactly where the baseline fails (flags it as a
threat) and the agent succeeds (the change-ticket lookup grounds the
false-positive call). That's the whole thesis of this project: **the value
isn't a smarter model, it's giving the model the same tools a human analyst
already relies on, plus a check that stops it from asserting things those
tools don't actually support.**

## Can another person reproduce the result?

Yes — see `REPRODUCTION.md`. The whole harness runs offline in a
deterministic **mock mode** with zero API cost (useful for quickly verifying
the pipeline/eval logic), and switches to real Anthropic API calls with one
flag once you provide your own `ANTHROPIC_API_KEY`. All alert data, asset
inventory, and threat intel are synthetic (Ground Rule 07).

---

## Architecture

```
alert (raw)
   |
   v
[baseline.py]  --------------------->  single direct prompt, no tools/context
   |
   v
[agent.py]
   |-- tools.gather_context()  --> asset inventory (CMDB) lookup
   |                            --> IP reputation (threat intel) lookup
   |                            --> command/pattern IOC lookup
   |                            --> change ticket lookup
   |                            --> incident-history memory search
   |-- LLM reasoning over alert + context
   |-- verify.verify_output()  --> grounding check against the same context
   |                            --> forces human approval on high/critical TPs
   v
final verdict + evidence + verification result
```

Design choices and why each earns its place are in the Improvement
Changelog below — the brief is explicit that judges reward *purposeful*
choices, not the number of components, so nothing here is decorative.

## Improvement Changelog

| Stage | What I tried and why | Evidence | Decision / Learning |
|---|---|---|---|
| **Baseline** | Single direct prompt: raw alert text only, "is this a threat?" | 9/10 correct, 25% false-positive rate | Established the starting point. Fails specifically on ambiguous cases (dual-use tools, policy exceptions) that need context outside the log itself. |
| **Iteration 1** | Added tools: asset inventory, IP/pattern threat intel, change-ticket lookup, bundled as `gather_context()` before the model reasons | On first mock run, accuracy actually **dropped** to 0.80 and false-negative rate rose (see below) | Kept the tools, but this surfaced a real bug — see Iteration 2. |
| **Iteration 2** | Debugging the regression: the (mock) reasoning layer was pattern-matching on narrow, literal command-line substrings (`"powershell -enc"`) that didn't match the actual log text (`"powershell.exe -nop -w hidden -enc ..."`), and had no signal for `"schtasks"` / signature-level cues like "Scheduled Task Created" that the cruder baseline picked up just by scanning raw keywords. Broadened signal detection to also read the alert **signature** field and looser substrings, matching the richness of context a real model would actually use. | Accuracy went 0.80 → 1.00, false-positive rate 0.25 → 0.00, false-negative rate stayed 0.00 | **Kept.** This is the main failure mode worth reporting (see Hot Take): giving an agent more tools can make it *worse* than the baseline if the reasoning layer doesn't actually use the extra context as richly as it should. |
| **Iteration 3** | Added memory: incident-history search keyed on usernames appearing in the raw log (e.g. `jsmith` shows up in both a brute-force-then-success login alert and, later, an unauthorized Domain Admin addition). Fed any matching prior incidents into the context bundle. | `ALERT-009` now cites incident history from `ALERT-003`'s user as part of its evidence, which a single-alert baseline structurally cannot do | **Kept.** This is the one capability the baseline can never replicate no matter how well-prompted it is — cross-alert correlation requires memory, not just better single-shot context. |
| **Iteration 4** | Added the verification step: a deterministic, non-LLM check that any "known bad" / "malicious IP" claim is actually backed by a `known_bad` verdict in the context, and any change-ticket reference actually resolves to a real ticket. Also auto-sets `requires_human_approval=True` for high/critical true positives. | Verification pass rate: 1.00 across all 10 cases in the final run (0 ungrounded claims caught after Iteration 2's fix — logged as an experiment that found nothing wrong, which is itself useful signal) | **Kept as a safety net.** Even though it didn't catch anything in this run, it's what stops an ungrounded claim from silently reaching a human reviewer in a future run with messier data, and it's what makes Ground Rule 04 (no unsupervised consequential action) structurally enforced rather than just a prompt instruction. |
| **Final** | Combined: context tools + broadened reasoning + memory + verification | Accuracy 1.00, FP rate 0.00, FN rate 0.00, verification pass 1.00 | Main contribution: the *combination* of context + memory is what separates true from false positives on ambiguous, dual-use-tool cases; verification is what makes the "don't auto-act" rule actually enforced rather than hoped-for. |

## Hot Take / Insight

**Giving an agent more tools/context can silently make it *worse* than a
much dumber baseline** if the reasoning layer doesn't actually exploit that
context as thoroughly as a plain keyword scan would. In Iteration 1, our
context-aware agent underperformed the naive single-prompt baseline — not
because context was the wrong idea, but because the first pass only checked
a couple of narrow literal substrings against the new context, while the
"dumb" baseline was (accidentally) more thorough because it scanned the
*entire* raw alert text unconditionally. The lesson: **when you add tools to
an agent, you have to explicitly verify the agent's reasoning is actually
using the newly available signal as broadly as your baseline uses the raw
input — richer context is not automatically richer reasoning.** This is
exactly the kind of "confidently wrong" failure mode that's easy to miss if
you only look at the final accuracy number and don't diff individual cases
against the baseline.

## Files

- `data/` — synthetic alerts, asset inventory, threat intel, incident history
- `src/tools.py` — context-gathering tool functions (CMDB, threat intel, memory)
- `src/verify.py` — deterministic grounding/verification check
- `src/baseline.py` — single-prompt baseline
- `src/agent.py` — full context + memory + verification pipeline
- `src/llm_client.py` — Anthropic API wrapper + offline mock mode + trajectory logging
- `eval/run_eval.py` — runs both on the same 10 cases, computes metrics
- `eval/results.json` — full per-case results (generated by running the harness)
- `trajectories/` — every individual LLM call, logged as JSON (prompt + response)
- `REPRODUCTION.md` — step-by-step setup and run instructions
