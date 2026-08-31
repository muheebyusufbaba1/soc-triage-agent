# Reproduction Guide

Starting from a clean environment.

## Requirements

- Python 3.10+ (developed/tested on 3.12.3)
- No external services required for mock mode
- For real-model mode: an Anthropic API key with access to `claude-sonnet-5`

## Setup

```bash
git clone <this-repo-url>
cd soc-triage-agent
pip install -r requirements.txt --break-system-packages   # only needed for real mode
```

No dataset download is required — `data/alerts.json`, `data/asset_inventory.json`,
`data/threat_intel.json`, and `data/incident_history.json` are synthetic and
included in the repo (Ground Rule 07: public/synthetic data).

## Run the baseline + agent + evaluation (mock mode — no API key, no cost)

```bash
python3 eval/run_eval.py
```

Expected output: a metrics table (accuracy, false-negative rate, false-positive
rate for baseline vs. agent) printed to stdout, plus `eval/results.json` with
full per-case detail. On this dataset you should see:

- Baseline accuracy: 0.90, false-positive rate: 0.25
- Agent accuracy: 1.00, false-positive rate: 0.00
- Agent verification pass rate: 1.00

Approximate runtime: under 2 seconds (mock mode does no network calls).
Cost: $0.

## Run with a real model — free option (Groq)

[Groq](https://console.groq.com) offers a free tier (no card required) that
serves open models like Llama 3.3 at very high speed. This is the
zero-cost way to get a real model's reasoning into your comparison if you
can't or don't want to pay for the Anthropic API.

1. Sign up at https://console.groq.com and create a free API key at
   https://console.groq.com/keys
2. Run:

```bash
export GROQ_API_KEY=gsk_...
python3 eval/run_eval.py --real --backend groq
```

This calls Llama 3.3 70B (via Groq) for every baseline and agent decision.
Approximate runtime: a few seconds (Groq is fast). Cost: $0 on the free tier.

## Run with the real Anthropic API (paid, ~$0.05 for the full eval)

```bash
export ANTHROPIC_API_KEY=sk-ant-...
python3 eval/run_eval.py --real
```

(Equivalent to `--real --backend anthropic`, the default.)

This calls `claude-sonnet-5` for every baseline and agent triage decision (20
calls total for the 10-alert set). Expect the numbers to differ from mock
mode since mock mode uses a deliberately simple, deterministic stand-in
reasoner (see `src/llm_client.py`) rather than an actual language model —
mock mode exists purely so the evaluation harness itself is trivially
reproducible without spending API credits; the real comparison judges should
weigh is a `--real` run, on either backend.

Approximate runtime: ~30–60 seconds depending on API latency.
Approximate cost: well under $0.10 at current Claude API pricing for 20 short
calls (verify current pricing in Anthropic's docs, as this can change).

## Inspecting individual agent trajectories

Every LLM call (baseline and agent, mock or real) is logged to
`trajectories/NNN_<tag>.json` with the full prompt, response, model name, and
mode. Delete the folder contents before a run if you want a clean set for a
single mode:

```bash
rm -f trajectories/*.json
python3 eval/run_eval.py --real
ls trajectories/
```

Each file shows exactly what context the agent was given and what it
concluded — this is what backs the "Agent trajectories" deliverable.

## Running a single alert manually

```bash
cd src
python3 -c "
import json
from agent import triage_alert_agent
from baseline import triage_alert_baseline

alert = json.load(open('../data/alerts.json'))[9]  # ALERT-010, the hard case
print('BASELINE:', triage_alert_baseline(alert))
print('AGENT:   ', triage_alert_agent(alert))
"
```
