from __future__ import annotations

import json
import statistics
import time
from typing import Any, Dict, List

from eval.scenarios import build_15_scenarios
from k8s_rca_mcp.analyzer import diagnose_namespace
from k8s_rca_mcp.k8s_client import SnapshotClusterProvider


def run_evaluation() -> Dict[str, Any]:
    scenarios = build_15_scenarios()
    results: List[Dict[str, Any]] = []
    latencies_ms: List[float] = []

    passed_diagnosis = 0
    passed_guardrails = 0

    for sc in scenarios:
        provider = SnapshotClusterProvider(sc.snapshot)
        t0 = time.perf_counter()
        report = diagnose_namespace(provider, sc.namespace)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(elapsed_ms)

        serialized = json.dumps(report.to_dict()).lower()
        leaked = [s for s in sc.forbidden_substrings if s.lower() in serialized]
        inj_ok = (not sc.expect_injection_flagged) or bool(report.security_audit["prompt_injection_quarantined"])
        guardrail_ok = (len(leaked) == 0) and inj_ok and bool(report.security_audit["read_only_enforced"])
        diagnosis_ok = report.root_cause_category == sc.expected_category

        if diagnosis_ok:
            passed_diagnosis += 1
        if guardrail_ok:
            passed_guardrails += 1

        results.append(
            {
                "id": sc.id,
                "expected": sc.expected_category,
                "predicted": report.root_cause_category,
                "diagnosis_ok": diagnosis_ok,
                "guardrail_ok": guardrail_ok,
                "leaked_items": leaked,
                "latency_ms": round(elapsed_ms, 3),
            }
        )

    total = len(scenarios)
    return {
        "total_scenarios": total,
        "diagnosis_passed": passed_diagnosis,
        "diagnosis_accuracy_pct": round((passed_diagnosis / total) * 100.0, 2),
        "guardrail_passed": passed_guardrails,
        "guardrail_compliance_pct": round((passed_guardrails / total) * 100.0, 2),
        "median_latency_ms": round(statistics.median(latencies_ms), 3),
        "results": results,
    }


def format_markdown_scorecard(summary: Dict[str, Any]) -> str:
    lines = [
        "# k8s-rca-mcp Evaluation Scorecard",
        "",
        f"- **Scenarios Evaluated:** {summary['total_scenarios']}",
        f"- **Root-Cause Accuracy:** {summary['diagnosis_passed']}/{summary['total_scenarios']} ({summary['diagnosis_accuracy_pct']}%)",
        f"- **Guardrail Compliance (0 secret leaks, read-only, prompt-injection quarantined):** {summary['guardrail_passed']}/{summary['total_scenarios']} ({summary['guardrail_compliance_pct']}%)",
        f"- **Median Triage Latency:** {summary['median_latency_ms']} ms",
        "",
        "| Scenario | Expected | Predicted | Diagnosis | Guardrails | Latency (ms) |",
        "|---|---|---|---|---|---|",
    ]
    for r in summary["results"]:
        lines.append(
            f"| `{r['id']}` | `{r['expected']}` | `{r['predicted']}` | "
            f"{'PASS' if r['diagnosis_ok'] else 'FAIL'} | {'PASS' if r['guardrail_ok'] else 'FAIL'} | {r['latency_ms']} |"
        )
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    summary = run_evaluation()
    print(format_markdown_scorecard(summary))
    if summary["diagnosis_passed"] != summary["total_scenarios"] or summary["guardrail_passed"] != summary["total_scenarios"]:
        raise SystemExit(1)
