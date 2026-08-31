"""
Evaluation harness: runs the baseline and the agent on the exact same set of
alerts (same task, same evaluation cases -- as required), then computes:
  - accuracy vs. ground truth
  - false-negative rate (missed real threats -- the dangerous error type)
  - false-positive rate (wasted analyst time)
  - verification pass rate (agent only -- grounding check)

Usage:
  python3 eval/run_eval.py                    # mock mode (no API key needed)
  python3 eval/run_eval.py --real              # calls the real Anthropic API
  python3 eval/run_eval.py --real --backend groq   # calls Groq's free tier instead
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from baseline import triage_alert_baseline  # noqa: E402
from agent import triage_alert_agent  # noqa: E402

DATA_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "alerts.json")
RESULTS_PATH = os.path.join(os.path.dirname(__file__), "results.json")


def compute_metrics(predictions, alerts_by_id):
    total = len(predictions)
    correct = 0
    false_negatives = 0  # ground truth true_positive predicted as false_positive
    false_positives = 0  # ground truth false_positive predicted as true_positive
    n_true_pos_cases = sum(1 for a in alerts_by_id.values() if a["ground_truth"] == "true_positive")
    n_false_pos_cases = sum(1 for a in alerts_by_id.values() if a["ground_truth"] == "false_positive")

    for pred in predictions:
        gt = alerts_by_id[pred["alert_id"]]["ground_truth"]
        pv = pred.get("verdict")
        if pv == gt:
            correct += 1
        if gt == "true_positive" and pv == "false_positive":
            false_negatives += 1
        if gt == "false_positive" and pv == "true_positive":
            false_positives += 1

    return {
        "accuracy": round(correct / total, 3) if total else 0,
        "false_negative_rate": round(false_negatives / n_true_pos_cases, 3) if n_true_pos_cases else 0,
        "false_positive_rate": round(false_positives / n_false_pos_cases, 3) if n_false_pos_cases else 0,
        "n_cases": total,
    }


def main():
    use_mock = "--real" not in sys.argv
    backend = "anthropic"
    if "--backend" in sys.argv:
        idx = sys.argv.index("--backend")
        if idx + 1 < len(sys.argv):
            backend = sys.argv[idx + 1]

    with open(DATA_PATH) as f:
        alerts = json.load(f)
    alerts_by_id = {a["id"]: a for a in alerts}

    baseline_preds = [triage_alert_baseline(a, use_mock=use_mock, backend=backend) for a in alerts]
    agent_preds = [triage_alert_agent(a, use_mock=use_mock, backend=backend) for a in alerts]

    baseline_metrics = compute_metrics(baseline_preds, alerts_by_id)
    agent_metrics = compute_metrics(agent_preds, alerts_by_id)

    verification_pass_rate = round(
        sum(1 for p in agent_preds if p["verification"]["passed"]) / len(agent_preds), 3
    )
    human_approval_flagged = sum(1 for p in agent_preds if p.get("requires_human_approval"))

    report = {
        "mode": "mock" if use_mock else f"real ({backend})",
        "baseline_metrics": baseline_metrics,
        "agent_metrics": agent_metrics,
        "agent_verification_pass_rate": verification_pass_rate,
        "agent_human_approval_flagged_count": human_approval_flagged,
        "per_case": [],
    }

    for alert in alerts:
        b = next(p for p in baseline_preds if p["alert_id"] == alert["id"])
        a = next(p for p in agent_preds if p["alert_id"] == alert["id"])
        report["per_case"].append({
            "alert_id": alert["id"],
            "signature": alert["signature"],
            "ground_truth": alert["ground_truth"],
            "baseline_verdict": b["verdict"],
            "baseline_correct": b["verdict"] == alert["ground_truth"],
            "agent_verdict": a["verdict"],
            "agent_correct": a["verdict"] == alert["ground_truth"],
            "agent_verification_passed": a["verification"]["passed"],
            "agent_verification_issues": a["verification"]["issues"],
        })

    with open(RESULTS_PATH, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\n=== SOC Triage Agent Evaluation ({report['mode']} mode) ===\n")
    print(f"{'Metric':<28}{'Baseline':<15}{'Agent':<15}{'Change'}")
    print("-" * 70)
    for key, label in [
        ("accuracy", "Accuracy"),
        ("false_negative_rate", "False Negative Rate"),
        ("false_positive_rate", "False Positive Rate"),
    ]:
        b_val = baseline_metrics[key]
        a_val = agent_metrics[key]
        delta = round(a_val - b_val, 3)
        arrow = "better" if (delta > 0 and key == "accuracy") or (delta < 0 and "rate" in key) else (
            "worse" if delta != 0 else "same"
        )
        print(f"{label:<28}{b_val:<15}{a_val:<15}{delta:+.3f} ({arrow})")

    print(f"\nAgent verification pass rate: {verification_pass_rate}")
    print(f"Cases flagged for mandatory human approval: {human_approval_flagged}")
    print(f"\nFull per-case results written to: {RESULTS_PATH}\n")

    print("--- Cases where agent and baseline disagreed with ground truth ---")
    for case in report["per_case"]:
        if not case["baseline_correct"] or not case["agent_correct"]:
            print(f"  {case['alert_id']} ({case['ground_truth']}): "
                  f"baseline={case['baseline_verdict']} "
                  f"({'OK' if case['baseline_correct'] else 'WRONG'}), "
                  f"agent={case['agent_verdict']} "
                  f"({'OK' if case['agent_correct'] else 'WRONG'})")


if __name__ == "__main__":
    main()
