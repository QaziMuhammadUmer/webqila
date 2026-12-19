"""Reproducible benchmark scorer comparing WebQila, OWASP ZAP, and Nuclei normalized JSON outputs.

Does NOT fabricate results. Supply a ground-truth manifest and one or more engine result JSON files:
    python benchmarks/benchmark_runner.py \
        --ground-truth benchmarks/ground_truth/juice_shop.json \
        --result webqila=benchmarks/results/webqila.json \
        --result zap=benchmarks/results/zap.json \
        --result nuclei=benchmarks/results/nuclei.json

Each engine result JSON file is expected to have the shape:
    {
      "engine": "webqila",
      "duration_seconds": 12.4,
      "endpoints_discovered": 18,
      "findings": [
        {"cwe": "CWE-693", "affected_url": "http://127.0.0.1:3000/", "severity": "MEDIUM", "verification_status": "CONFIRMED"}
      ]
    }
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple


@dataclass
class EngineMetrics:
    engine: str
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    f1: float
    duration_seconds: float
    endpoints_discovered: int


def score_engine_findings(
    engine: str,
    ground_truth: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    *,
    duration_seconds: float = 0.0,
    endpoints_discovered: int = 0,
) -> EngineMetrics:
    """Compute TP, FP, FN, Precision, Recall, and F1 by matching (CWE, path_contains)."""
    matched_gt_ids: Set[str] = set()
    matched_finding_indices: Set[int] = set()

    for gt in ground_truth:
        gt_id = str(gt.get("id", ""))
        gt_cwe = str(gt.get("cwe", "")).upper().strip()
        gt_path = str(gt.get("path_contains", "")).lower().strip()
        for idx, finding in enumerate(findings):
            f_cwe = str(finding.get("cwe", "")).upper().strip()
            f_url = str(finding.get("affected_url", "")).lower()
            if f_cwe == gt_cwe and (not gt_path or gt_path in f_url):
                matched_gt_ids.add(gt_id)
                matched_finding_indices.add(idx)

    tp = len(matched_gt_ids)
    fn = max(0, len(ground_truth) - tp)
    fp = max(0, len(findings) - len(matched_finding_indices))
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return EngineMetrics(
        engine=engine,
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        duration_seconds=round(float(duration_seconds), 2),
        endpoints_discovered=int(endpoints_discovered),
    )


def format_markdown_table(metrics_list: List[EngineMetrics]) -> str:
    lines = [
        "| Engine | TP | FP | FN | Precision | Recall | F1 | Endpoints | Duration (s) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for m in metrics_list:
        lines.append(
            f"| {m.engine} | {m.true_positives} | {m.false_positives} | {m.false_negatives} "
            f"| {m.precision:.2%} | {m.recall:.2%} | {m.f1:.2%} | {m.endpoints_discovered} | {m.duration_seconds:.2f} |"
        )
    return "\n".join(lines)


def _parse_kv(raw: str) -> Tuple[str, Path]:
    if "=" not in raw:
        raise argparse.ArgumentTypeError("Expected format ENGINE=PATH_TO_JSON")
    name, path_str = raw.split("=", 1)
    return name.strip().lower(), Path(path_str.strip())


def main() -> int:
    parser = argparse.ArgumentParser(description="Score normalized scanner outputs against ground truth.")
    parser.add_argument("--ground-truth", required=True, type=Path, help="Ground-truth JSON manifest path.")
    parser.add_argument(
        "--result",
        action="append",
        required=True,
        type=_parse_kv,
        help="Engine result JSON in the form engine=path.json (repeatable).",
    )
    parser.add_argument("--json-out", type=Path, default=None, help="Optional output path for scored JSON.")
    args = parser.parse_args()

    gt_doc = json.loads(args.ground_truth.read_text(encoding="utf-8"))
    gt_items = gt_doc.get("expected_findings", [])

    results: List[EngineMetrics] = []
    for engine_name, res_path in args.result:
        if not res_path.exists():
            print(f"Skipping '{engine_name}': file not found ({res_path})")
            continue
        doc = json.loads(res_path.read_text(encoding="utf-8"))
        metrics = score_engine_findings(
            engine=engine_name,
            ground_truth=gt_items,
            findings=doc.get("findings", []),
            duration_seconds=doc.get("duration_seconds", 0.0),
            endpoints_discovered=doc.get("endpoints_discovered", 0),
        )
        results.append(metrics)

    print(format_markdown_table(results))
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps([m.__dict__ for m in results], indent=2),
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
